// SPDX-License-Identifier: GPL-3.0-or-later

//! The editor of one key's policy: a draft, checked as the user types, and what it would
//! change in words.
//!
//! The window never writes the configuration. Save sends the whole draft to the agent,
//! which checks it again, asks the user in its own dialog and writes the file. The draft
//! is checked here with the agent's own parsers and loosening rules, so the editor can
//! say before Save what the agent will say after it. For a vault key the choices that
//! would go past what the item allows are disabled: an entry may only tighten the item.
//! For a security key the controls of what never applies are left out, as the
//! configuration refuses those settings: the device signs after each touch, so nothing is
//! kept unlocked or locked again, and the gate is `none` or `confirm`.

use std::str::FromStr;

use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, Retention};
use chaveiro_core::policy::{format_sign_session, parse_sign_session};
use chaveiro_core::policy_change::{PolicyChange, PolicySetting, PolicyText, policy_changes};
use chaveiro_i18n::tr;
use chaveiro_proto::{SshKey, SshKeyPolicy, SshKeySource, VaultSshKeyPolicy};

use crate::policy_terms::{burst_words, origin_list_words, prompt_mode_words, relock_list_words};

/// The retention presets, in the order the editor offers them; one more choice is a
/// duration the user types.
pub const RETENTION_PRESETS: [&str; 5] = ["never", "15m", "1h", "8h", "session"];

/// The session events a key can lock on.
pub const RELOCK_EVENTS: [&str; 3] = ["screen-lock", "suspend", "logout"];

/// The signing sessions the editor offers; another value comes from the file.
const SIGN_SESSION_PRESETS: [&str; 4] = ["off", "1h", "4h", "8h"];

/// What the user changes in the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEdit {
    /// The gate at this index of the offered gates.
    Gate(usize),
    /// `retain`: a preset index, or `RETENTION_PRESETS.len()` for the typed duration.
    Retain(usize),
    /// The typed duration for `retain`.
    RetainText(String),
    /// `max_retain`, as [`PolicyEdit::Retain`].
    MaxRetain(usize),
    /// The typed duration for `max_retain`.
    MaxRetainText(String),
    /// Locks on the event at this index of [`RELOCK_EVENTS`], or not.
    Relock(usize, bool),
    /// Removes the origin at this index.
    RemoveOrigin(usize),
    /// The origin being typed.
    OriginText(String),
    /// Adds the origin being typed.
    AddOrigin,
    /// Only the graphical dialog may approve.
    GuiOnly(bool),
    /// The dialog offers "allow this process".
    Burst(bool),
    /// The signing session at this index of the view's choices.
    SignSession(usize),
}

impl PolicyEdit {
    /// The setting this edit changes.
    const fn setting(&self) -> PolicySetting {
        match self {
            Self::Gate(_) => PolicySetting::Gate,
            Self::Retain(_) | Self::RetainText(_) => PolicySetting::Retain,
            Self::MaxRetain(_) | Self::MaxRetainText(_) => PolicySetting::MaxRetain,
            Self::Relock(..) => PolicySetting::RelockOn,
            Self::RemoveOrigin(_) | Self::OriginText(_) | Self::AddOrigin => PolicySetting::Origins,
            Self::GuiOnly(_) => PolicySetting::Prompt,
            Self::Burst(_) => PolicySetting::Burst,
            Self::SignSession(_) => PolicySetting::SignSession,
        }
    }
}

/// A retention choice.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Duration {
    Preset(usize),
    Typed(String),
}

impl Duration {
    fn of(text: &str) -> Self {
        RETENTION_PRESETS
            .iter()
            .position(|preset| *preset == text)
            .map_or_else(|| Self::Typed(text.to_owned()), Self::Preset)
    }

    fn text(&self) -> &str {
        match self {
            Self::Preset(index) => RETENTION_PRESETS.get(*index).copied().unwrap_or_default(),
            Self::Typed(text) => text.trim(),
        }
    }

    /// The text as the field shows it: a typed one untrimmed, so typing a space keeps it.
    fn shown(&self) -> &str {
        match self {
            Self::Preset(_) => self.text(),
            Self::Typed(text) => text,
        }
    }

    fn choice(&self) -> usize {
        match self {
            Self::Preset(index) => *index,
            Self::Typed(_) => RETENTION_PRESETS.len(),
        }
    }
}

/// Where the edit stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorPhase {
    /// The user is editing.
    Editing,
    /// Saved; the agent's dialog is up, and the editor waits as long as it does.
    Waiting,
    /// The agent did not save it, for this reason; the draft is kept.
    Failed(String),
}

/// One choice of a segmented control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoiceView {
    /// Its words.
    pub label: String,
    /// What it means, for a gate.
    pub explanation: String,
    /// It is the chosen one.
    pub selected: bool,
    /// It may be chosen: a vault item's ceiling or the gate may rule it out.
    pub enabled: bool,
}

/// One line of the summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLine {
    /// The change in words: `Approval: one click per use → no approval`.
    pub text: String,
    /// It asks for less or reaches further.
    pub loosens: bool,
}

/// The editor as the window shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEditorView {
    /// The key's name.
    pub key: String,
    /// The gates offered.
    pub gates: Vec<ChoiceView>,
    /// `retain`: the presets, then "Custom".
    pub retain: Vec<ChoiceView>,
    /// The typed duration for `retain`.
    pub retain_text: String,
    /// `max_retain`, as `retain`.
    pub max_retain: Vec<ChoiceView>,
    /// The typed duration for `max_retain`.
    pub max_retain_text: String,
    /// One toggle per [`RELOCK_EVENTS`].
    pub relock: Vec<ChoiceView>,
    /// The origins in the draft.
    pub origins: Vec<String>,
    /// The origin being typed.
    pub origin_text: String,
    /// Why the typed origin cannot be added; empty when it can.
    pub origin_problem: String,
    /// "Dialog only" is on, and whether it may be turned off.
    pub gui_only: ChoiceView,
    /// "Allow this process" is offered, and whether it may be turned on.
    pub burst: ChoiceView,
    /// The signing sessions to choose from.
    pub sign_session: Vec<ChoiceView>,
    /// What Save would change.
    pub summary: Vec<SummaryLine>,
    /// Some change loosens the key: the agent will ask for its secret.
    pub loosens: bool,
    /// What is wrong with the draft, one problem per line; empty when nothing is.
    pub problems: String,
    /// What the vault item allows, in words; empty for a key file.
    pub ceiling: String,
    /// Why some settings are not offered, in words; empty when every one is.
    pub device_note: String,
    /// The settings the key takes. A setting left out has no control in the window.
    pub offered: Vec<PolicySetting>,
    /// Save does something and is allowed.
    pub can_save: bool,
    /// The agent's dialog is up.
    pub waiting: bool,
    /// Why the last Save did not save; empty otherwise.
    pub failure: String,
}

impl PolicyEditorView {
    /// Whether the window shows the control of `setting`.
    #[must_use]
    pub fn offers(&self, setting: PolicySetting) -> bool {
        self.offered.contains(&setting)
    }
}

/// The editor of one key's policy. See the [module documentation](self).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEditor {
    key: String,
    /// What holds the key: it decides the gates and the settings the editor offers.
    source: SshKeySource,
    original: KeyPolicy,
    ceiling: Option<KeyPolicy>,
    gate: String,
    retain: Duration,
    max_retain: Duration,
    relock: Vec<String>,
    origins: Vec<String>,
    origin_text: String,
    gui_only: bool,
    burst: bool,
    sign_session: String,
    phase: EditorPhase,
    /// The policy of a key not made yet: it starts from the vault default, and keeping
    /// that default is a choice like any other.
    new_key: bool,
}

/// A policy as the control channel writes it: values in configuration syntax.
fn wire_policy(policy: &KeyPolicy) -> SshKeyPolicy {
    SshKeyPolicy {
        gate: policy.gate.to_string(),
        retain: policy.retain.to_string(),
        max_retain: policy.max_retain.to_string(),
        relock_on: policy.relock_on.iter().map(ToString::to_string).collect(),
        origins: policy.origins.iter().map(ToString::to_string).collect(),
        gui_only: gui_only(policy),
        burst: policy.burst,
        sign_session: format_sign_session(policy.sign_session),
    }
}

impl PolicyEditor {
    /// An editor for the policy of a new vault key, with the vault default chosen: what
    /// the agent gives a key item that names no setting.
    #[must_use]
    pub fn for_new_key() -> Self {
        let original = KeyPolicy::vault_default();
        let policy = wire_policy(&original);
        Self {
            key: String::new(),
            source: SshKeySource::Vault,
            original,
            ceiling: None,
            gate: policy.gate,
            retain: Duration::of(&policy.retain),
            max_retain: Duration::of(&policy.max_retain),
            relock: policy.relock_on,
            origins: policy.origins,
            origin_text: String::new(),
            gui_only: policy.gui_only,
            burst: policy.burst,
            sign_session: policy.sign_session,
            phase: EditorPhase::Editing,
            new_key: true,
        }
    }

    /// The settings of a new key's policy that differ from the vault default, as the
    /// request carries them, or what is wrong with the draft.
    ///
    /// # Errors
    ///
    /// The draft's problems, one per line, as the editor shows them.
    pub fn new_key_policy(&self) -> Result<VaultSshKeyPolicy, Vec<String>> {
        self.checked()?;
        let default = wire_policy(&KeyPolicy::vault_default());
        let draft = self.draft();
        let differs = |draft: &str, default: &str| (draft != default).then(|| draft.to_owned());
        Ok(VaultSshKeyPolicy {
            gate: differs(&draft.gate, &default.gate),
            retain: differs(&draft.retain, &default.retain),
            max_retain: differs(&draft.max_retain, &default.max_retain),
            relock_on: (draft.relock_on != default.relock_on).then_some(draft.relock_on),
            origins: (draft.origins != default.origins).then_some(draft.origins),
            prompt: (draft.gui_only != default.gui_only)
                .then(|| if draft.gui_only { "gui-only" } else { "any" }.to_owned()),
            burst: (draft.burst != default.burst).then_some(draft.burst),
            sign_session: differs(&draft.sign_session, &default.sign_session),
        })
    }

    /// Holds the draft while the new key it belongs to waits for the agent's dialog, or
    /// lets it be edited again.
    pub fn hold(&mut self, waiting: bool) {
        self.phase = if waiting { EditorPhase::Waiting } else { EditorPhase::Editing };
    }

    /// An editor for `key`, or `None` when its agent cannot edit policies or the key's
    /// policy is blocked, such as a vault key while the vault is locked.
    #[must_use]
    pub fn open(key: &SshKey) -> Option<Self> {
        let edit = key.policy_edit.as_ref().filter(|edit| edit.blocked.is_none())?;
        let original = parse(&key.name, &key.policy).ok()?;
        let ceiling = match &edit.ceiling {
            Some(ceiling) => Some(parse(&key.name, ceiling).ok()?),
            None => None,
        };
        let policy = &key.policy;
        Some(Self {
            key: key.name.clone(),
            source: key.source,
            original,
            ceiling,
            gate: policy.gate.clone(),
            retain: Duration::of(&policy.retain),
            max_retain: Duration::of(&policy.max_retain),
            relock: policy.relock_on.clone(),
            origins: policy.origins.clone(),
            origin_text: String::new(),
            gui_only: policy.gui_only,
            burst: policy.burst,
            sign_session: policy.sign_session.clone(),
            phase: EditorPhase::Editing,
            new_key: false,
        })
    }

    /// The key edited.
    #[must_use]
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Where the edit stands.
    #[must_use]
    pub const fn phase(&self) -> &EditorPhase {
        &self.phase
    }

    /// The gates the editor offers: a key file's own passphrase, the vault's master
    /// password, or for a security key only the two that ask nothing typed.
    fn gates(&self) -> Vec<&'static str> {
        match self.source {
            SshKeySource::File => vec!["none", "confirm", "passphrase"],
            SshKeySource::Vault => vec!["none", "confirm", "master"],
            // A source of a newer agent gets the gates every source has.
            SshKeySource::SecurityKey
            | SshKeySource::Tpm
            | SshKeySource::SecureEnclave
            | SshKeySource::Other => Gate::SECURITY_KEY.map(Gate::as_str).to_vec(),
        }
    }

    /// Whether the key takes `setting` at all. A security key's device, or the TPM, signs
    /// after each touch or request, so the configuration refuses what unlocks, keeps or
    /// relocks it; the answer is the one the configuration's parser uses.
    fn takes(&self, setting: PolicySetting) -> bool {
        !self.source.is_device() || setting.applies_to_security_key()
    }

    /// Takes in what the user changed. Nothing changes while the dialog is up, and a
    /// setting the key does not take stays as it is.
    pub fn apply(&mut self, edit: PolicyEdit) {
        if self.phase == EditorPhase::Waiting || !self.takes(edit.setting()) {
            return;
        }
        if matches!(self.phase, EditorPhase::Failed(_)) {
            self.phase = EditorPhase::Editing;
        }
        match edit {
            PolicyEdit::Gate(index) => {
                let Some(gate) = self.gates().get(index).copied() else { return };
                if !self.gate_allowed(gate) {
                    return;
                }
                self.gate = gate.to_owned();
                // A gate that asks on every use keeps nothing: the configuration says so.
                if retypes(gate) {
                    self.retain = Duration::of("never");
                    self.max_retain = Duration::of("never");
                    self.burst = false;
                    self.sign_session = "off".to_owned();
                }
            }
            PolicyEdit::Retain(index) => {
                if let Some(choice) = self.duration_choice(index, &self.retain) {
                    self.retain = choice;
                }
            }
            PolicyEdit::RetainText(text) => self.retain = Duration::Typed(text),
            PolicyEdit::MaxRetain(index) => {
                if let Some(choice) = self.duration_choice(index, &self.max_retain) {
                    self.max_retain = choice;
                }
            }
            PolicyEdit::MaxRetainText(text) => self.max_retain = Duration::Typed(text),
            PolicyEdit::Relock(index, on) => {
                let Some(event) = RELOCK_EVENTS.get(index) else { return };
                if !on && self.ceiling_relocks(event) {
                    return;
                }
                self.relock.retain(|held| held != event);
                if on {
                    self.relock.push((*event).to_owned());
                    self.relock.sort_by_key(|held| RELOCK_EVENTS.iter().position(|e| e == held));
                }
            }
            PolicyEdit::RemoveOrigin(index) => {
                if index < self.origins.len() {
                    self.origins.remove(index);
                }
            }
            PolicyEdit::OriginText(text) => self.origin_text = text,
            PolicyEdit::AddOrigin => {
                if self.origin_problem().is_none() && !self.origin_text.trim().is_empty() {
                    self.origins.push(self.origin_text.trim().to_owned());
                    self.origin_text.clear();
                }
            }
            PolicyEdit::GuiOnly(on) => {
                if on || !self.ceiling.as_ref().is_some_and(gui_only) {
                    self.gui_only = on;
                }
            }
            PolicyEdit::Burst(on) => {
                if !on || self.burst_allowed() {
                    self.burst = on;
                }
            }
            PolicyEdit::SignSession(index) => {
                if let Some(chosen) = self.session_choices().into_iter().nth(index)
                    && self.session_allowed(&chosen)
                {
                    self.sign_session = chosen;
                }
            }
        }
    }

    /// The choice at `index` for a retention now `current`, if it may be chosen. The
    /// typed choice starts from the value in effect.
    fn duration_choice(&self, index: usize, current: &Duration) -> Option<Duration> {
        if retypes(&self.gate) {
            return None;
        }
        match RETENTION_PRESETS.get(index) {
            Some(preset) => self.retention_allowed(preset).then_some(Duration::Preset(index)),
            None if index == RETENTION_PRESETS.len() => {
                Some(Duration::Typed(current.text().to_owned()))
            }
            None => None,
        }
    }

    fn gate_allowed(&self, gate: &str) -> bool {
        let Ok(gate) = Gate::from_str(gate) else { return false };
        self.ceiling.as_ref().is_none_or(|ceiling| {
            gate == ceiling.gate || gate.strictness() > ceiling.gate.strictness()
        })
    }

    fn retention_allowed(&self, text: &str) -> bool {
        let Ok(retention) = Retention::from_str(text) else { return false };
        self.ceiling.as_ref().is_none_or(|ceiling| retention <= ceiling.max_retain)
    }

    fn ceiling_relocks(&self, event: &str) -> bool {
        self.ceiling
            .as_ref()
            .is_some_and(|ceiling| ceiling.relock_on.iter().any(|held| held.to_string() == event))
    }

    /// A burst may be turned on unless a retyping gate forbids it or the item's ceiling has
    /// none. A ceiling whose gate asks nothing has no burst to offer, so it holds none back:
    /// the agent compares with the same rule (`policy_changes`) and takes a burst under a
    /// gate that asks as stricter than no approval at all.
    fn burst_allowed(&self) -> bool {
        !retypes(&self.gate)
            && self
                .ceiling
                .as_ref()
                .is_none_or(|ceiling| ceiling.burst || ceiling.gate == Gate::None)
    }

    /// The signing sessions the editor offers: the presets, and the key's own value when
    /// the configuration wrote another.
    fn session_choices(&self) -> Vec<String> {
        let mut choices = SIGN_SESSION_PRESETS.map(str::to_owned).to_vec();
        let written = format_sign_session(self.original.sign_session);
        if !choices.contains(&written) {
            choices.push(written);
        }
        choices
    }

    /// Whether `text` may be chosen: a session is a click's, so only under "confirm", and
    /// no longer than the item's ceiling where that asks for anything.
    fn session_allowed(&self, text: &str) -> bool {
        let Ok(session) = parse_sign_session(text) else { return false };
        session.is_zero()
            || self.gate == "confirm"
                && self.ceiling.as_ref().is_none_or(|ceiling| {
                    session <= ceiling.sign_session || ceiling.gate == Gate::None
                })
    }

    /// Why the typed origin cannot be added, or `None` when it can (or nothing is typed).
    fn origin_problem(&self) -> Option<String> {
        let text = self.origin_text.trim();
        if text.is_empty() {
            return None;
        }
        let rule = match OriginRule::from_str(text) {
            Ok(rule) => rule,
            Err(message) => return Some(message),
        };
        if self.origins.iter().any(|held| OriginRule::from_str(held).ok().as_ref() == Some(&rule)) {
            return Some(tr!(
                "expected a new origin | received: {text}, already listed",
                text = format!("{text:?}")
            ));
        }
        if let Some(ceiling) = &self.ceiling
            && !ceiling.origins.contains(&rule)
        {
            return Some(tr!(
                "expected an origin the vault item allows | received: {text}",
                text = format!("{text:?}")
            ));
        }
        None
    }

    /// The draft as the agent takes it.
    #[must_use]
    pub fn draft(&self) -> SshKeyPolicy {
        SshKeyPolicy {
            gate: self.gate.clone(),
            retain: self.retain.text().to_owned(),
            max_retain: self.max_retain.text().to_owned(),
            relock_on: self.relock.clone(),
            origins: self.origins.clone(),
            gui_only: self.gui_only,
            burst: self.burst,
            sign_session: self.sign_session.clone(),
        }
    }

    /// The draft's changes, or what is wrong with it.
    fn checked(&self) -> Result<Vec<PolicyChange>, Vec<String>> {
        let draft = self.draft();
        let policy = parse(&self.key, &draft)?;
        if let Some(ceiling) = &self.ceiling {
            let beyond: Vec<String> = policy_changes(ceiling, &policy)
                .into_iter()
                .filter(|change| change.loosens)
                .map(|change| {
                    tr!(
                        "({setting}): expected at most what the vault item allows, {allowed} | received: {received}",
                        setting = change.setting,
                        allowed = change.from,
                        received = change.to
                    )
                })
                .collect();
            if !beyond.is_empty() {
                return Err(beyond);
            }
        }
        Ok(policy_changes(&self.original, &policy))
    }

    /// Starts a save: the draft to send, or `None` when Save has nothing to do.
    pub fn save(&mut self) -> Option<SshKeyPolicy> {
        if self.phase == EditorPhase::Waiting || !self.checked().is_ok_and(|c| !c.is_empty()) {
            return None;
        }
        self.phase = EditorPhase::Waiting;
        Some(self.draft())
    }

    /// The agent did not save the draft, for `reason`.
    pub fn failed(&mut self, reason: String) {
        self.phase = EditorPhase::Failed(reason);
    }

    /// The editor as the window shows it.
    #[must_use]
    pub fn view(&self) -> PolicyEditorView {
        let strict = retypes(&self.gate);
        let gates = self
            .gates()
            .iter()
            .map(|gate| ChoiceView {
                label: gate_label(gate).to_owned(),
                explanation: gate_explanation(gate).to_owned(),
                selected: self.gate == *gate,
                enabled: self.gate_allowed(gate),
            })
            .collect();
        let durations = |chosen: &Duration| -> Vec<ChoiceView> {
            RETENTION_PRESETS
                .iter()
                .map(|preset| (retention_label(preset), self.retention_allowed(preset)))
                .chain([(tr!("Custom").to_owned(), true)])
                .enumerate()
                .map(|(index, (label, allowed))| ChoiceView {
                    label,
                    explanation: String::new(),
                    selected: chosen.choice() == index,
                    enabled: allowed && !strict,
                })
                .collect()
        };
        let relock = RELOCK_EVENTS
            .iter()
            .map(|event| ChoiceView {
                label: relock_label(event).to_owned(),
                explanation: String::new(),
                selected: self.relock.iter().any(|held| held == event),
                enabled: !self.ceiling_relocks(event),
            })
            .collect();
        let (summary, problems, can_save) = match self.checked() {
            Ok(changes) => {
                let lines: Vec<SummaryLine> = changes.iter().map(summary_line).collect();
                // A new key may keep the vault default: no change is still a policy.
                let can_save = !lines.is_empty() || self.new_key;
                (lines, String::new(), can_save)
            }
            Err(problems) => (Vec::new(), problems.join("\n"), false),
        };
        let waiting = self.phase == EditorPhase::Waiting;
        PolicyEditorView {
            key: self.key.clone(),
            gates,
            retain: durations(&self.retain),
            retain_text: self.retain.shown().to_owned(),
            max_retain: durations(&self.max_retain),
            max_retain_text: self.max_retain.shown().to_owned(),
            relock,
            origins: self.origins.clone(),
            origin_text: self.origin_text.clone(),
            origin_problem: self.origin_problem().unwrap_or_default(),
            gui_only: ChoiceView {
                label: tr!("Only in the dialog, never a terminal").to_owned(),
                explanation: String::new(),
                selected: self.gui_only,
                enabled: !self.ceiling.as_ref().is_some_and(gui_only),
            },
            burst: ChoiceView {
                label: tr!("Offer “allow this process” for a burst of uses").to_owned(),
                explanation: String::new(),
                selected: self.burst,
                enabled: self.burst_allowed() || self.burst,
            },
            sign_session: self
                .session_choices()
                .into_iter()
                .map(|choice| ChoiceView {
                    label: session_label(&choice),
                    explanation: String::new(),
                    selected: self.sign_session == choice,
                    enabled: self.session_allowed(&choice),
                })
                .collect(),
            loosens: summary.iter().any(|line| line.loosens),
            summary,
            problems,
            ceiling: self.ceiling.as_ref().map(ceiling_words).unwrap_or_default(),
            offered: PolicySetting::ALL
                .into_iter()
                .filter(|setting| self.takes(*setting))
                .collect(),
            device_note: if self.source == SshKeySource::Tpm {
                tr!(
                    "The TPM signs for each request, so nothing is kept unlocked and nothing locks again. Only the settings below apply."
                )
                .to_owned()
            } else if self.source == SshKeySource::SecureEnclave {
                tr!(
                    "The Secure Enclave signs after each Touch ID or password check, so nothing is kept unlocked and nothing locks again. Only the settings below apply."
                )
                .to_owned()
            } else if self.source == SshKeySource::SecurityKey {
                tr!(
                    "The device signs after each touch, so nothing is kept unlocked and nothing locks again. Only the settings below apply."
                )
                .to_owned()
            } else {
                String::new()
            },
            can_save: can_save && !waiting,
            waiting,
            failure: match &self.phase {
                EditorPhase::Failed(reason) => reason.clone(),
                _ => String::new(),
            },
        }
    }
}

fn parse(key: &str, policy: &SshKeyPolicy) -> Result<KeyPolicy, Vec<String>> {
    PolicyText {
        gate: &policy.gate,
        retain: &policy.retain,
        max_retain: &policy.max_retain,
        relock_on: &policy.relock_on,
        origins: &policy.origins,
        gui_only: policy.gui_only,
        burst: policy.burst,
        sign_session: &policy.sign_session,
    }
    .parse(key)
    .map_err(|errors| errors.iter().map(ToString::to_string).collect())
}

fn retypes(gate: &str) -> bool {
    Gate::from_str(gate).is_ok_and(Gate::retypes_secret)
}

fn gui_only(policy: &KeyPolicy) -> bool {
    policy.prompt == chaveiro_core::policy::PromptMode::GuiOnly
}

/// A gate's name in the editor, in the language in use.
#[must_use]
pub fn gate_label(gate: &str) -> &str {
    match gate {
        "none" => tr!("No approval"),
        "confirm" => tr!("Confirm"),
        "passphrase" => tr!("Passphrase"),
        "master" => tr!("Master password"),
        other => other,
    }
}

fn gate_explanation(gate: &str) -> &'static str {
    match gate {
        "none" => tr!("Any allowed program signs without a dialog."),
        "confirm" => tr!("A click in the dialog, then kept for a while."),
        "passphrase" => tr!("The key's passphrase on every use; nothing is kept."),
        "master" => tr!("The vault's master password on every use; nothing is kept."),
        _ => "",
    }
}

/// What a gate asks, as the summary says it.
pub(crate) fn gate_words(gate: &str) -> &str {
    match gate {
        "none" => tr!("no approval"),
        "confirm" => tr!("one click per use"),
        "passphrase" => tr!("passphrase every use"),
        "master" => tr!("master password every use"),
        other => other,
    }
}

/// A retention in words: `8 hours`, `the session`.
#[must_use]
pub fn retention_label(text: &str) -> String {
    match text {
        "never" => tr!("retention" => "Never").to_owned(),
        "session" => tr!("retention" => "Session").to_owned(),
        "15m" => tr!("15 min").to_owned(),
        "1h" => tr!("1 hour").to_owned(),
        "8h" => tr!("8 hours").to_owned(),
        other => other.to_owned(),
    }
}

fn session_label(text: &str) -> String {
    match text {
        "off" => tr!("signing session" => "Off").to_owned(),
        "4h" => tr!("4 hours").to_owned(),
        other => retention_label(other),
    }
}

fn relock_label(event: &str) -> &str {
    match event {
        "screen-lock" => tr!("Screen lock"),
        "suspend" => tr!("Suspend"),
        "logout" => tr!("relock event" => "Log out"),
        other => other,
    }
}

fn summary_line(change: &PolicyChange) -> SummaryLine {
    let (from, to) = (&change.from, &change.to);
    let text = match change.setting {
        PolicySetting::Gate => {
            tr!("Approval: {from} → {to}", from = gate_words(from), to = gate_words(to))
        }
        PolicySetting::Retain => {
            tr!("Kept for: {from} → {to}", from = retention_label(from), to = retention_label(to))
        }
        PolicySetting::MaxRetain => {
            tr!("At most: {from} → {to}", from = retention_label(from), to = retention_label(to))
        }
        PolicySetting::RelockOn => tr!(
            "Locks on: {from} → {to}",
            from = relock_list_words(from),
            to = relock_list_words(to)
        ),
        PolicySetting::Origins => tr!(
            "Answers: {from} → {to}",
            from = origin_list_words(from),
            to = origin_list_words(to)
        ),
        PolicySetting::Prompt => {
            tr!("Dialog: {from} → {to}", from = prompt_mode_words(from), to = prompt_mode_words(to))
        }
        PolicySetting::Burst => {
            tr!("Burst: {from} → {to}", from = burst_words(from), to = burst_words(to))
        }
        PolicySetting::SignSession => tr!(
            "Signing session: {from} → {to}",
            from = session_label(from),
            to = session_label(to)
        ),
    };
    SummaryLine { text, loosens: change.loosens }
}

fn ceiling_words(ceiling: &KeyPolicy) -> String {
    let kept = match ceiling.max_retain.to_string().as_str() {
        "never" => tr!("nothing kept unlocked").to_owned(),
        "session" => tr!("kept for the session").to_owned(),
        other => tr!("kept {duration}", duration = retention_label(other)),
    };
    tr!(
        "The vault item allows at most: {gate}, {kept}, from {origins}. Looser choices are off.",
        gate = gate_words(&ceiling.gate.to_string()),
        kept = kept,
        origins = origin_list_words(&PolicySetting::Origins.value_in(ceiling))
    )
}

#[cfg(test)]
mod tests;
