// SPDX-License-Identifier: GPL-3.0-or-later

//! What a reload of the configuration loosens outside the policies of the keys it already
//! serves: the settings of the agent and of each vault, a vault that was not there before,
//! and a key that was not served before.
//!
//! A served key is compared with [`crate::policy_change::policy_changes`]. A key that was
//! not served is compared with [`default_file_key_policy`], the policy of an entry that
//! sets nothing but its path: adding a key with the defaults or stricter asks nothing.
//!
//! Settings compared, and when each one loosens. A vault's settings are named after the
//! table that holds them, `vault.cli_gate` or `vaults.work.cli_gate`:
//!
//! | setting                | looser when                                                |
//! |------------------------|------------------------------------------------------------|
//! | `agent.burst`          | "allow this process" lasts longer                          |
//! | `agent.allow_screen_capture` | it goes from `false` to `true`                     |
//! | `window.auto_type`     | it goes from `false` to `true`: the window may type secrets |
//! | `update.check`         | it goes from `false` to `true`: the agent then asks the feed |
//! | `update.channel`       | it goes from `stable` to `beta`: pre-releases are offered   |
//! | `update.install`       | it goes from `ask` to `when-locked`: updates install unasked |
//! | `vault`, `vaults.<name>` | the vault was not in the file before, or reads another source |
//! | `….cli_gate`           | it asks for less, as a key's `gate` does                   |
//! | `….lock_after`         | it is longer, or `never`                                   |
//! | `….relock_on`          | an event is removed                                        |
//! | `….clipboard_clear`    | a copied secret stays longer                               |
//! | `….quick_unlock_max_age` | quick unlock goes on longer without the password         |
//! | `….quick_unlock_after_restart` | it goes from `false` to `true`                     |
//! | `….quick_unlock_login_password` | it goes from `false` to `true`: the Mac's login password then opens the vault |
//!
//! `agent.openssh_pipe` is not compared. It serves the same keys under the same policies and
//! the same access list on a second name, so it asks for no less and keeps no secret
//! longer: a program that can open that pipe can open the agent's own.
//!
//! A setting the file leaves out counts at its default, so removing a vault's table from
//! the file is read as each of its settings going back to its default, and a vault added
//! has its settings compared with the defaults besides being a loosening of its own.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use crate::config::{
    Config, UpdateChannel, UpdateConfig, UpdateInstall, VaultConfig, default_file_key_policy,
};
use crate::duration::{format_duration, parse_duration};
use crate::policy::{Gate, KeyPolicy, RelockEvent, parse_sign_session};
use crate::policy_change::{PolicyChange, policy_changes};
use crate::source_words::Fit;

/// How the `purpose` of the audit record of a loosening reload starts, before its changes:
/// it tells the record from the one of a policy edit, which has the same action.
pub const RELOAD_PURPOSE_PREFIX: &str = "reload: ";

/// As [`RELOAD_PURPOSE_PREFIX`], for a change the window's Settings page asked for: the
/// agent wrote the file, and asked first about what loosens as for a reload.
pub const SETTINGS_PURPOSE_PREFIX: &str = "settings: ";

/// One setting outside the keys that differs between two configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingChange {
    /// The setting as the file names it, table first: `vault.cli_gate`,
    /// `vaults.work.lock_after`. A vault added or removed is its table alone.
    pub setting: String,
    /// Its value before, as the configuration writes it.
    pub from: String,
    /// Its value after.
    pub to: String,
    /// True when the new value asks for less or keeps a secret at hand for longer.
    pub loosens: bool,
    /// Its values before and after in full, for the audit log, when the dialog shows them
    /// cut to fit: a vault's source (see [`crate::source_words`]).
    pub whole: Option<(String, String)>,
}

impl fmt::Display for SettingChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The line goes to the audit log, which keeps a value the dialog cut whole.
        let (from, to) =
            self.whole.as_ref().map_or((&self.from, &self.to), |(from, to)| (from, to));
        write!(f, "{} {from} → {to}", self.setting)
    }
}

/// The settings outside the keys that differ from `old` to `new`, in the order of the
/// table in the module docs, vault by vault: those of `old` in its order, then the ones
/// only `new` has.
#[must_use]
pub fn setting_changes(old: &Config, new: &Config) -> Vec<SettingChange> {
    let mut changes = Vec::new();
    push_change(
        &mut changes,
        "agent.burst".to_owned(),
        format_duration(old.agent.burst),
        format_duration(new.agent.burst),
        old.agent.burst.loosens_to(&new.agent.burst),
    );
    // Screenshots and screen sharing that capture the dialog and the window record what
    // they show: a revealed field, what is being approved.
    push_change(
        &mut changes,
        "agent.allow_screen_capture".to_owned(),
        old.agent.allow_screen_capture.to_string(),
        new.agent.allow_screen_capture.to_string(),
        old.agent.allow_screen_capture.loosens_to(&new.agent.allow_screen_capture),
    );
    // A typed secret is keystrokes: whatever reads the keyboard sees it, and it goes to
    // whichever program the window decides was in front.
    push_change(
        &mut changes,
        "window.auto_type".to_owned(),
        old.window.auto_type.to_string(),
        new.window.auto_type.to_string(),
        old.window.auto_type.loosens_to(&new.window.auto_type),
    );
    push_update_changes(&mut changes, &old.update, &new.update);
    let names = old.vaults.iter().chain(&new.vaults).map(|vault| vault.name.as_str());
    let mut seen = BTreeSet::new();
    for name in names.filter(|name| seen.insert(*name)) {
        let (before, after) = (old.vault(name), new.vault(name));
        // The table the file writes now, or the one it wrote for a vault it dropped.
        let Some(table) = after.or(before).map(|vault| vault.table.as_str()) else { continue };
        // A vault serves its SSH keys and takes a master password in the agent's dialogs:
        // one the user did not approve is not taken in unasked, and neither is a name the
        // user approved pointed at another database or account.
        match (before, after) {
            (None, Some(added)) => changes.push(SettingChange {
                setting: table.to_owned(),
                from: "none".to_owned(),
                to: added.source.words(Fit::Cut),
                loosens: true,
                whole: Some(("none".to_owned(), added.source.words(Fit::Whole))),
            }),
            (Some(before), Some(after)) if before.source.identity() != after.source.identity() => {
                let (before_identity, after_identity) =
                    (before.source.identity(), after.source.identity());
                // The two read apart however alike they look, so the user never approves
                // text that cannot be told from the other: cut, else whole, else spelled
                // out. The audit line has them whole, else spelled out.
                let (from, to) = crate::source_words::shown_apart(
                    (&before_identity, |fit| before.source.words(fit)),
                    (&after_identity, |fit| after.source.words(fit)),
                );
                let whole = crate::source_words::shown_apart(
                    (&before_identity, |fit| before.source.words(fit.max(Fit::Whole))),
                    (&after_identity, |fit| after.source.words(fit.max(Fit::Whole))),
                );
                changes.push(SettingChange {
                    setting: table.to_owned(),
                    from,
                    to,
                    loosens: true,
                    whole: Some(whole),
                });
            }
            _ => {}
        }
        let before = before.map_or_else(VaultSettings::defaults, VaultSettings::of);
        let after = after.map_or_else(VaultSettings::defaults, VaultSettings::of);
        before.push_changes_to(&after, table, &mut changes);
    }
    changes
}

/// When a change of a setting of this type, from one value to another, loosens it.
trait Loosens {
    fn loosens_to(&self, new: &Self) -> bool;
}

/// Every flag compared here is off on its strict side.
impl Loosens for bool {
    fn loosens_to(&self, new: &Self) -> bool {
        *new && !*self
    }
}

/// Every time compared here keeps something at hand for that long. `never` is
/// [`Duration::MAX`].
impl Loosens for Duration {
    fn loosens_to(&self, new: &Self) -> bool {
        new > self
    }
}

/// A gate that asks for as much in another way counts too: what was approved is not asked
/// any more.
impl Loosens for Gate {
    fn loosens_to(&self, new: &Self) -> bool {
        new != self && new.strictness() <= self.strictness()
    }
}

impl Loosens for UpdateChannel {
    fn loosens_to(&self, new: &Self) -> bool {
        *self == Self::Stable && *new == Self::Beta
    }
}

impl Loosens for UpdateInstall {
    fn loosens_to(&self, new: &Self) -> bool {
        *self == Self::Ask && *new == Self::WhenLocked
    }
}

/// The events that lock a vault: taking any of them off loosens.
impl Loosens for BTreeSet<RelockEvent> {
    fn loosens_to(&self, new: &Self) -> bool {
        !self.is_subset(new)
    }
}

/// Whether changing `setting`, named as the file names it, from the text `from` to the text
/// `to` loosens it, by the ordering of the table in the module docs. Values are written as
/// [`setting_changes`] writes them.
///
/// False for a value that does not parse, which the agent refuses, and for a setting that is
/// not in the table, a vault's source among them.
#[must_use]
pub fn setting_loosens(setting: &str, from: &str, to: &str) -> bool {
    fn parsed<T: Loosens>(from: &str, to: &str, parse: impl Fn(&str) -> Option<T>) -> bool {
        matches!((parse(from), parse(to)), (Some(from), Some(to)) if from.loosens_to(&to))
    }
    let duration = |text: &str| parse_duration(text).ok();
    let flag = |text: &str| text.parse::<bool>().ok();
    match setting.rsplit_once('.').map_or(setting, |(_, key)| key) {
        "burst" | "clipboard_clear" | "quick_unlock_max_age" => parsed(from, to, duration),
        "sign_session" => parsed(from, to, |text| parse_sign_session(text).ok()),
        "lock_after" => parsed(from, to, |text| match text {
            "never" => Some(Duration::MAX),
            text => duration(text),
        }),
        "allow_screen_capture"
        | "auto_type"
        | "check"
        | "quick_unlock_after_restart"
        | "quick_unlock_login_password" => parsed(from, to, flag),
        "cli_gate" => parsed(from, to, |text| text.parse::<Gate>().ok()),
        "channel" => parsed(from, to, |text| text.parse::<UpdateChannel>().ok()),
        "install" => parsed(from, to, |text| text.parse::<UpdateInstall>().ok()),
        "relock_on" => parsed(from, to, events_of),
        _ => false,
    }
}

/// The events of a list as [`events_text`] writes it.
fn events_of(text: &str) -> Option<BTreeSet<RelockEvent>> {
    let listed = text.strip_prefix('[')?.strip_suffix(']')?;
    listed.split(", ").filter(|event| !event.is_empty()).map(|event| event.parse().ok()).collect()
}

/// Adds the changes of the `[update]` table: each of its settings that goes toward asking the
/// feed, offering pre-releases or installing without being asked loosens.
fn push_update_changes(changes: &mut Vec<SettingChange>, old: &UpdateConfig, new: &UpdateConfig) {
    push_change(
        changes,
        "update.check".to_owned(),
        old.check.to_string(),
        new.check.to_string(),
        old.check.loosens_to(&new.check),
    );
    push_change(
        changes,
        "update.channel".to_owned(),
        old.channel.as_str().to_owned(),
        new.channel.as_str().to_owned(),
        old.channel.loosens_to(&new.channel),
    );
    push_change(
        changes,
        "update.install".to_owned(),
        old.install.as_str().to_owned(),
        new.install.as_str().to_owned(),
        old.install.loosens_to(&new.install),
    );
}

/// The `[update]` settings no looser than `approved` or `wanted`: the check is on only when
/// both have it on, the channel is `beta` only when both say so, and updates install on
/// their own only when both allow it.
#[must_use]
pub fn stricter_update(approved: &UpdateConfig, wanted: &UpdateConfig) -> UpdateConfig {
    let both = |one: bool, other: bool| one && other;
    UpdateConfig {
        check: both(approved.check, wanted.check),
        channel: if approved.channel == UpdateChannel::Beta && wanted.channel == UpdateChannel::Beta
        {
            UpdateChannel::Beta
        } else {
            UpdateChannel::Stable
        },
        install: if approved.install == UpdateInstall::WhenLocked
            && wanted.install == UpdateInstall::WhenLocked
        {
            UpdateInstall::WhenLocked
        } else {
            UpdateInstall::Ask
        },
    }
}

/// Adds the change of `setting` to `changes`, when there is one.
fn push_change(
    changes: &mut Vec<SettingChange>,
    setting: String,
    from: String,
    to: String,
    loosens: bool,
) {
    if from != to {
        changes.push(SettingChange { setting, from, to, loosens, whole: None });
    }
}

/// How the policy of a key that was not served before differs from the policy of an entry
/// that sets nothing but its path. Empty when it is the same.
#[must_use]
pub fn new_key_changes(policy: &KeyPolicy) -> Vec<PolicyChange> {
    policy_changes(&default_file_key_policy(), policy)
}

/// The settings of one vault, each at its default when the file leaves it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSettings {
    /// `cli_gate`.
    pub cli_gate: Gate,
    /// `lock_after`; `None` is `never`.
    pub lock_after: Option<Duration>,
    /// `relock_on`.
    pub relock_on: BTreeSet<RelockEvent>,
    /// `clipboard_clear`.
    pub clipboard_clear: Duration,
    /// `quick_unlock_max_age`.
    pub quick_unlock_max_age: Duration,
    /// `quick_unlock_after_restart`.
    pub quick_unlock_after_restart: bool,
    /// `quick_unlock_login_password`.
    pub quick_unlock_login_password: bool,
}

impl VaultSettings {
    /// The settings that are no looser than `approved` or `wanted`, by the ordering of the
    /// table in the module docs. A tie in `cli_gate` keeps `approved`'s gate.
    #[must_use]
    pub fn stricter(approved: &Self, wanted: &Self) -> Self {
        let cli_gate = if wanted.cli_gate.strictness() > approved.cli_gate.strictness() {
            wanted.cli_gate
        } else {
            approved.cli_gate
        };
        Self {
            cli_gate,
            // `None` never locks: it is longer than any duration.
            lock_after: match (approved.lock_after, wanted.lock_after) {
                (Some(one), Some(other)) => Some(one.min(other)),
                (one, other) => one.or(other),
            },
            relock_on: approved.relock_on.union(&wanted.relock_on).copied().collect(),
            clipboard_clear: approved.clipboard_clear.min(wanted.clipboard_clear),
            quick_unlock_max_age: approved.quick_unlock_max_age.min(wanted.quick_unlock_max_age),
            quick_unlock_after_restart: approved.quick_unlock_after_restart
                && wanted.quick_unlock_after_restart,
            quick_unlock_login_password: approved.quick_unlock_login_password
                && wanted.quick_unlock_login_password,
        }
    }

    /// The settings of a vault whose table sets none of them.
    #[must_use]
    pub fn defaults() -> Self {
        Self {
            cli_gate: Gate::Confirm,
            lock_after: Some(VaultConfig::DEFAULT_LOCK_AFTER),
            relock_on: RelockEvent::defaults(),
            clipboard_clear: VaultConfig::DEFAULT_CLIPBOARD_CLEAR,
            quick_unlock_max_age: VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE,
            quick_unlock_after_restart: VaultConfig::DEFAULT_QUICK_UNLOCK_AFTER_RESTART,
            quick_unlock_login_password: VaultConfig::DEFAULT_QUICK_UNLOCK_LOGIN_PASSWORD,
        }
    }

    /// The settings `vault` has.
    #[must_use]
    pub fn of(vault: &VaultConfig) -> Self {
        Self {
            cli_gate: vault.cli_gate,
            lock_after: vault.lock_after,
            relock_on: vault.relock_on.clone(),
            clipboard_clear: vault.clipboard_clear,
            quick_unlock_max_age: vault.quick_unlock_max_age,
            quick_unlock_after_restart: vault.quick_unlock_after_restart,
            quick_unlock_login_password: vault.quick_unlock_login_password,
        }
    }

    /// Sets these settings on `vault`.
    fn apply_to(&self, vault: &mut VaultConfig) {
        vault.cli_gate = self.cli_gate;
        vault.lock_after = self.lock_after;
        vault.relock_on.clone_from(&self.relock_on);
        vault.clipboard_clear = self.clipboard_clear;
        vault.quick_unlock_max_age = self.quick_unlock_max_age;
        vault.quick_unlock_after_restart = self.quick_unlock_after_restart;
        vault.quick_unlock_login_password = self.quick_unlock_login_password;
    }

    /// Adds to `changes` the settings that differ from these to `new`, named under `table`.
    fn push_changes_to(&self, new: &Self, table: &str, changes: &mut Vec<SettingChange>) {
        let mut compare = |setting: &str, from: String, to: String, loosens: bool| {
            push_change(changes, format!("{table}.{setting}"), from, to, loosens);
        };
        compare(
            "cli_gate",
            self.cli_gate.to_string(),
            new.cli_gate.to_string(),
            self.cli_gate.loosens_to(&new.cli_gate),
        );
        compare(
            "lock_after",
            lock_after_text(self.lock_after),
            lock_after_text(new.lock_after),
            // `None` never locks: it is longer than any duration.
            self.lock_after
                .unwrap_or(Duration::MAX)
                .loosens_to(&new.lock_after.unwrap_or(Duration::MAX)),
        );
        compare(
            "relock_on",
            events_text(&self.relock_on),
            events_text(&new.relock_on),
            self.relock_on.loosens_to(&new.relock_on),
        );
        compare(
            "clipboard_clear",
            format_duration(self.clipboard_clear),
            format_duration(new.clipboard_clear),
            self.clipboard_clear.loosens_to(&new.clipboard_clear),
        );
        compare(
            "quick_unlock_max_age",
            format_duration(self.quick_unlock_max_age),
            format_duration(new.quick_unlock_max_age),
            self.quick_unlock_max_age.loosens_to(&new.quick_unlock_max_age),
        );
        compare(
            "quick_unlock_after_restart",
            self.quick_unlock_after_restart.to_string(),
            new.quick_unlock_after_restart.to_string(),
            self.quick_unlock_after_restart.loosens_to(&new.quick_unlock_after_restart),
        );
        // Anyone who knows the Mac's login password opens the vault, and a new fingerprint
        // stops turning quick unlock off: only the `false` to `true` move gives that up.
        compare(
            "quick_unlock_login_password",
            self.quick_unlock_login_password.to_string(),
            new.quick_unlock_login_password.to_string(),
            self.quick_unlock_login_password.loosens_to(&new.quick_unlock_login_password),
        );
    }
}

/// The settings outside the keys that [`setting_changes`] compares, as one value: what a
/// baseline of the configuration holds of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecuritySettings {
    /// `agent.burst`.
    pub burst: Duration,
    /// `agent.allow_screen_capture`.
    pub allow_screen_capture: bool,
    /// `window.auto_type`.
    pub auto_type: bool,
    /// The `[update]` table.
    pub update: UpdateConfig,
    /// The settings of each vault, by its name.
    pub vaults: BTreeMap<String, VaultSettings>,
    /// What each vault reads, by its name, as [`VaultSource::identity`] writes it.
    ///
    /// [`VaultSource::identity`]: crate::config::VaultSource::identity
    pub sources: BTreeMap<String, String>,
    /// What names each vault, by its name, as [`VaultSource::label`] writes it. For a vault
    /// of `vaults` with no source, a baseline written before the sources were recorded, it
    /// is the label of the vault whose key sealed that baseline: all the record vouches
    /// for. A vault with neither is one these settings do not know.
    ///
    /// [`VaultSource::label`]: crate::config::VaultSource::label
    pub labels: BTreeMap<String, String>,
}

impl SecuritySettings {
    /// What `config` sets.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            burst: config.agent.burst,
            allow_screen_capture: config.agent.allow_screen_capture,
            auto_type: config.window.auto_type,
            update: config.update,
            vaults: config
                .vaults
                .iter()
                .map(|vault| (vault.name.clone(), VaultSettings::of(vault)))
                .collect(),
            sources: config
                .vaults
                .iter()
                .map(|vault| (vault.name.clone(), vault.source.identity()))
                .collect(),
            labels: config
                .vaults
                .iter()
                .map(|vault| (vault.name.clone(), vault.source.label().to_owned()))
                .collect(),
        }
    }

    /// Whether these settings have the vault called `name` as `wanted` has it: by its
    /// source, or, for a record without one, by the label of the vault that sealed it.
    #[must_use]
    pub fn knows_vault(&self, name: &str, wanted: &Self) -> bool {
        if !self.vaults.contains_key(name) {
            return false;
        }
        match (self.sources.get(name), self.labels.get(name)) {
            (Some(known), _) => wanted.sources.get(name) == Some(known),
            (None, Some(label)) => wanted.labels.get(name) == Some(label),
            (None, None) => false,
        }
    }

    /// The settings no looser than `approved` or `wanted`, for the vaults of `wanted`. A
    /// vault `approved` does not know, by name and source, is held to the defaults, as a
    /// key the baseline does not know is: [`SecuritySettings::adds_vaults`] tells whether
    /// there is one.
    #[must_use]
    pub fn stricter(approved: &Self, wanted: &Self) -> Self {
        Self {
            burst: approved.burst.min(wanted.burst),
            allow_screen_capture: approved.allow_screen_capture && wanted.allow_screen_capture,
            auto_type: approved.auto_type && wanted.auto_type,
            update: stricter_update(&approved.update, &wanted.update),
            vaults: wanted
                .vaults
                .iter()
                .map(|(name, settings)| {
                    let known = approved
                        .knows_vault(name, wanted)
                        .then(|| approved.vaults.get(name))
                        .flatten();
                    let held = known.map_or_else(
                        || VaultSettings::stricter(&VaultSettings::defaults(), settings),
                        |approved| VaultSettings::stricter(approved, settings),
                    );
                    (name.clone(), held)
                })
                .collect(),
            sources: wanted.sources.clone(),
            labels: wanted.labels.clone(),
        }
    }

    /// Whether `wanted` has a vault that `approved` does not know, by name and source.
    #[must_use]
    pub fn adds_vaults(approved: &Self, wanted: &Self) -> bool {
        wanted.vaults.keys().any(|name| !approved.knows_vault(name, wanted))
    }

    /// `config` with these settings in place of its own. A vault these hold no settings
    /// for keeps its own, and no vault is added: the settings of a vault that is not
    /// there change nothing.
    #[must_use]
    pub fn applied_to(&self, mut config: Config) -> Config {
        config.agent.burst = self.burst;
        config.agent.allow_screen_capture = self.allow_screen_capture;
        config.window.auto_type = self.auto_type;
        config.update = self.update;
        for vault in &mut config.vaults {
            if let Some(settings) = self.vaults.get(&vault.name) {
                settings.apply_to(vault);
            }
        }
        config
    }
}

fn lock_after_text(lock_after: Option<Duration>) -> String {
    lock_after.map_or_else(|| "never".to_owned(), format_duration)
}

fn events_text(events: &BTreeSet<RelockEvent>) -> String {
    format!("[{}]", events.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Retention;
    use crate::policy_change::PolicySetting;

    const VAULT: &str = "[vault]\nserver = \"https://vault.example.com\"\n";

    fn config(text: &str) -> Config {
        text.parse().unwrap_or_else(|errors| panic!("(config {text:?}): {errors}"))
    }

    fn changes(old: &str, new: &str) -> Vec<(String, String, String, bool)> {
        setting_changes(&config(old), &config(new))
            .into_iter()
            .map(|change| (change.setting, change.from, change.to, change.loosens))
            .collect()
    }

    fn row(setting: &str, from: &str, to: &str, loosens: bool) -> (String, String, String, bool) {
        (setting.to_owned(), from.to_owned(), to.to_owned(), loosens)
    }

    #[test]
    fn serving_the_openssh_pipe_too_loosens_nothing() {
        let old: Config = "[agent]\nopenssh_pipe = false\n".parse().unwrap();
        let new: Config = "[agent]\nopenssh_pipe = true\n".parse().unwrap();
        assert_eq!(setting_changes(&old, &new), [], "(openssh_pipe turned on): expected none");
    }

    #[test]
    fn each_setting_is_classified_by_the_documented_ordering() {
        let rows: Vec<(&str, &str, &str, bool)> = vec![
            ("agent.burst", "[agent]\nburst = \"30s\"\n", "[agent]\nburst = \"2m\"\n", true),
            ("agent.burst", "[agent]\nburst = \"2m\"\n", "[agent]\nburst = \"30s\"\n", false),
            (
                "agent.allow_screen_capture",
                "[agent]\nallow_screen_capture = false\n",
                "[agent]\nallow_screen_capture = true\n",
                true,
            ),
            (
                "agent.allow_screen_capture",
                "[agent]\nallow_screen_capture = true\n",
                "[agent]\n",
                false,
            ),
            ("vault.cli_gate", "cli_gate = \"confirm\"\n", "cli_gate = \"none\"\n", true),
            ("vault.cli_gate", "cli_gate = \"confirm\"\n", "cli_gate = \"master\"\n", false),
            ("vault.lock_after", "lock_after = \"15m\"\n", "lock_after = \"1h\"\n", true),
            ("vault.lock_after", "lock_after = \"15m\"\n", "lock_after = \"never\"\n", true),
            ("vault.lock_after", "lock_after = \"never\"\n", "lock_after = \"1h\"\n", false),
            ("vault.relock_on", "relock_on = [\"screen-lock\"]\n", "relock_on = []\n", true),
            ("vault.relock_on", "relock_on = []\n", "relock_on = [\"suspend\"]\n", false),
            // #208: left out, it locks on every event; an empty list turns them off.
            ("vault.relock_on", "", "relock_on = []\n", true),
            ("vault.relock_on", "", "relock_on = [\"screen-lock\"]\n", true),
            ("vault.relock_on", "relock_on = []\n", "", false),
            (
                "vault.clipboard_clear",
                "clipboard_clear = \"30s\"\n",
                "clipboard_clear = \"5m\"\n",
                true,
            ),
            (
                "vault.quick_unlock_max_age",
                "quick_unlock_max_age = \"14d\"\n",
                "quick_unlock_max_age = \"30d\"\n",
                true,
            ),
            (
                "vault.quick_unlock_max_age",
                "quick_unlock_max_age = \"14d\"\n",
                "quick_unlock_max_age = \"1d\"\n",
                false,
            ),
            (
                "vault.quick_unlock_after_restart",
                "quick_unlock_after_restart = false\n",
                "quick_unlock_after_restart = true\n",
                true,
            ),
            (
                "vault.quick_unlock_after_restart",
                "quick_unlock_after_restart = true\n",
                "quick_unlock_after_restart = false\n",
                false,
            ),
            (
                "vault.quick_unlock_login_password",
                "quick_unlock_login_password = false\n",
                "quick_unlock_login_password = true\n",
                true,
            ),
            (
                "vault.quick_unlock_login_password",
                "quick_unlock_login_password = true\n",
                "quick_unlock_login_password = false\n",
                false,
            ),
        ];
        for (setting, old, new, loosens) in rows {
            // Agent settings are whole files; vault ones go under one [vault] table.
            let whole = |text: &str| {
                if text.starts_with('[') { text.to_owned() } else { format!("{VAULT}{text}") }
            };
            let received = changes(&whole(old), &whole(new));
            assert_eq!(
                received.iter().map(|change| (change.0.as_str(), change.3)).collect::<Vec<_>>(),
                [(setting, loosens)],
                "({setting} {old:?} → {new:?}): expected loosens = {loosens} | received: {received:?}"
            );
        }
    }

    #[test]
    fn a_vault_section_taken_out_counts_as_its_defaults() {
        let old = format!("{VAULT}cli_gate = \"master\"\nlock_after = \"5m\"\n");
        assert_eq!(
            changes(&old, ""),
            [
                row("vault.cli_gate", "master", "confirm", true),
                row("vault.lock_after", "5m", "15m", true)
            ]
        );
        assert_eq!(changes(VAULT, ""), []);
        // Turning it back on by leaving the setting out is a loosening too.
        let off = format!("{VAULT}quick_unlock_after_restart = false\n");
        assert_eq!(
            changes(&off, VAULT),
            [row("vault.quick_unlock_after_restart", "false", "true", true)]
        );
        // The login password is on only when the file says so: taking the line out turns it
        // off, which tightens.
        let on = format!("{VAULT}quick_unlock_login_password = true\n");
        assert_eq!(
            changes(&on, VAULT),
            [row("vault.quick_unlock_login_password", "true", "false", false)]
        );
    }

    /// The `[update]` table: asking the feed, offering pre-releases and installing without
    /// being asked each loosen, and the move back tightens.
    #[test]
    fn the_update_settings_loosen_toward_asking_the_feed_beta_and_installing_unasked() {
        let rows = [
            ("update.check", "[update]\ncheck = false\n", "[update]\ncheck = true\n", true),
            ("update.check", "[update]\ncheck = false\n", "", true),
            ("update.check", "", "[update]\ncheck = false\n", false),
            // Both written out: what no channel means depends on the version of the build.
            (
                "update.channel",
                "[update]\nchannel = \"stable\"\n",
                "[update]\nchannel = \"beta\"\n",
                true,
            ),
            (
                "update.channel",
                "[update]\nchannel = \"beta\"\n",
                "[update]\nchannel = \"stable\"\n",
                false,
            ),
            ("update.install", "", "[update]\ninstall = \"when-locked\"\n", true),
            ("update.install", "[update]\ninstall = \"when-locked\"\n", "", false),
        ];
        for (setting, old, new, loosens) in rows {
            let found = setting_changes(&config(old), &config(new));
            assert_eq!(found.len(), 1, "({setting}: {old:?} -> {new:?}): expected one change");
            assert_eq!(
                (found[0].setting.as_str(), found[0].loosens),
                (setting, loosens),
                "({old:?} -> {new:?}): expected {setting} to loosen = {loosens} | received: {:?}",
                found[0]
            );
        }
        let written_out = format!(
            "[update]\ncheck = true\nchannel = \"{}\"\n",
            UpdateChannel::OF_THIS_BUILD.as_str()
        );
        assert_eq!(changes("", &written_out), []);
    }

    #[test]
    fn the_stricter_update_settings_loosen_nothing_against_either_side() {
        let open = UpdateConfig {
            check: true,
            channel: UpdateChannel::Beta,
            install: UpdateInstall::WhenLocked,
        };
        let shut = UpdateConfig {
            check: false,
            channel: UpdateChannel::Stable,
            install: UpdateInstall::Ask,
        };
        assert_eq!(stricter_update(&open, &shut), shut);
        assert_eq!(stricter_update(&shut, &open), shut);
        assert_eq!(stricter_update(&open, &open), open);
        assert_eq!(stricter_update(&shut, &shut), shut);
        // One at a time, so each setting is held by its own rule.
        let beta_only = UpdateConfig { channel: UpdateChannel::Beta, ..shut };
        let check_only = UpdateConfig { check: true, ..shut };
        assert_eq!(stricter_update(&beta_only, &check_only), shut);
        // Applied to a configuration that wants the loose values, the approved ones win.
        let approved = SecuritySettings::of(&config("[update]\nchannel = \"stable\"\n"));
        let wanted = SecuritySettings::of(&config(
            "[update]\ncheck = true\nchannel = \"beta\"\ninstall = \"when-locked\"\n",
        ));
        let held = SecuritySettings::stricter(&approved, &wanted).applied_to(config(
            "[update]\ncheck = true\nchannel = \"beta\"\ninstall = \"when-locked\"\n",
        ));
        assert_eq!(
            held.update,
            UpdateConfig { channel: UpdateChannel::Stable, ..UpdateConfig::default() },
            "(approved defaults on stable against a file that loosens every [update] setting)"
        );
    }

    /// #208: a vault the file did not have is asked about, and its settings are compared
    /// with the defaults as a vault taken out is.
    #[test]
    fn a_vault_added_loosens_and_is_compared_with_the_defaults() {
        let work = "[vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n";
        assert_eq!(changes("", work), [row("vaults.work", "none", "~/work.kdbx", true)]);
        let open = format!("{work}relock_on = []\n");
        assert_eq!(
            changes("", &open),
            [
                row("vaults.work", "none", "~/work.kdbx", true),
                row("vaults.work.relock_on", &events_text(&RelockEvent::defaults()), "[]", true),
            ]
        );
        assert_eq!(changes(VAULT, VAULT), []);
    }

    /// #208: each vault is compared with the one of its name, under its own table.
    #[test]
    fn each_vault_is_compared_with_the_one_of_the_same_name() {
        let both = |work_gate: &str| {
            format!(
                "[vaults.default]\nserver = \"https://vault.example.com\"\n\
                 [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
                 cli_gate = \"{work_gate}\"\n"
            )
        };
        assert_eq!(
            changes(&both("master"), &both("none")),
            [row("vaults.work.cli_gate", "master", "none", true)]
        );
    }

    #[test]
    fn a_setting_loosens_by_name_and_text_as_it_does_between_two_files() {
        let rows = [
            ("agent.burst", "30s", "2m", true),
            ("agent.burst", "2m", "30s", false),
            ("agent.burst", "60s", "1m", false),
            ("agent.allow_screen_capture", "false", "true", true),
            ("agent.allow_screen_capture", "true", "false", false),
            ("window.auto_type", "false", "true", true),
            ("window.auto_type", "true", "false", false),
            ("update.check", "false", "true", true),
            ("update.channel", "stable", "beta", true),
            ("update.channel", "beta", "stable", false),
            ("update.install", "ask", "when-locked", true),
            ("update.install", "when-locked", "ask", false),
            ("vault.cli_gate", "confirm", "none", true),
            ("vault.cli_gate", "confirm", "master", false),
            ("vault.cli_gate", "confirm", "confirm", false),
            // As strict, in another secret: what was approved is not asked any more.
            ("vault.cli_gate", "master", "passphrase", true),
            ("vault.cli_gate", "passphrase", "master", true),
            ("vaults.work.lock_after", "15m", "never", true),
            ("vaults.work.lock_after", "never", "15m", false),
            ("vaults.work.lock_after", "15m", "0s", false),
            ("vault.relock_on", "[screen-lock, suspend]", "[suspend]", true),
            ("vault.relock_on", "[screen-lock]", "[]", true),
            ("vault.relock_on", "[]", "[logout]", false),
            ("vault.clipboard_clear", "30s", "0s", false),
            ("vault.clipboard_clear", "0s", "30s", true),
            ("vault.quick_unlock_max_age", "1d", "14d", true),
            ("vault.quick_unlock_after_restart", "false", "true", true),
            ("vault.quick_unlock_login_password", "false", "true", true),
            // Not a setting compared here.
            ("vault.sync_interval", "5m", "1h", false),
            ("vault", "a.example.com", "b.example.com", false),
            // A value the agent refuses, on either side.
            ("vault.clipboard_clear", "30s", "never", false),
            ("vault.clipboard_clear", "0", "30s", false),
            ("vault.clipboard_clear", "30s", "0", false),
            ("vault.lock_after", "abc", "never", false),
            ("vault.lock_after", "15m", "", false),
            ("vault.cli_gate", "master", "open", false),
            ("vault.relock_on", "[screen-lock]", "[lid-close]", false),
            ("vault.relock_on", "screen-lock", "[]", false),
            ("agent.allow_screen_capture", "false", "yes", false),
        ];
        for (setting, from, to, loosens) in rows {
            assert_eq!(
                setting_loosens(setting, from, to),
                loosens,
                "({setting}: {from:?} → {to:?}): expected loosens = {loosens}"
            );
        }
    }

    /// The stricter settings of two files differ from neither by a loosening, whichever way
    /// round they come.
    #[test]
    fn the_stricter_settings_loosen_nothing_against_either_side() {
        let strict = format!(
            "[window]\nauto_type = false\n[agent]\nburst = \"30s\"\nallow_screen_capture = false\n{VAULT}cli_gate = \"master\"\nlock_after = \"5m\"\n\
             relock_on = [\"screen-lock\"]\nclipboard_clear = \"10s\"\n\
             quick_unlock_max_age = \"1d\"\nquick_unlock_after_restart = false\n\
             quick_unlock_login_password = false\n"
        );
        let loose = format!(
            "[window]\nauto_type = true\n[agent]\nburst = \"5m\"\nallow_screen_capture = true\n{VAULT}cli_gate = \"none\"\nlock_after = \"never\"\n\
             relock_on = [\"suspend\"]\nclipboard_clear = \"5m\"\n\
             quick_unlock_max_age = \"30d\"\nquick_unlock_after_restart = true\n\
             quick_unlock_login_password = true\n"
        );
        for (approved, wanted) in [(&strict, &loose), (&loose, &strict), (&strict, &strict)] {
            let (approved, wanted) = (config(approved), config(wanted));
            let merged = SecuritySettings::stricter(
                &SecuritySettings::of(&approved),
                &SecuritySettings::of(&wanted),
            )
            .applied_to(wanted.clone());
            // What a change says of itself is what its two texts say.
            for change in setting_changes(&approved, &wanted) {
                assert_eq!(
                    setting_loosens(&change.setting, &change.from, &change.to),
                    change.loosens,
                    "(by its texts): expected the answer of the change | received: {change:?}"
                );
            }
            for (side, original) in [("approved", &approved), ("wanted", &wanted)] {
                let loosened: Vec<String> = setting_changes(original, &merged)
                    .iter()
                    .filter(|change| change.loosens)
                    .map(ToString::to_string)
                    .collect();
                assert!(
                    loosened.is_empty(),
                    "(stricter settings against {side}): expected nothing loosened | received: {loosened:?}"
                );
            }
        }
    }

    #[test]
    fn the_stricter_settings_take_each_value_from_whichever_side_asks_for_more() {
        let approved = config(&format!(
            "{VAULT}cli_gate = \"master\"\nlock_after = \"5m\"\nrelock_on = [\"screen-lock\"]\n"
        ));
        let wanted = config(&format!(
            "[agent]\nburst = \"5m\"\n{VAULT}cli_gate = \"none\"\nlock_after = \"never\"\n\
             relock_on = [\"suspend\"]\n"
        ));
        let merged = SecuritySettings::stricter(
            &SecuritySettings::of(&approved),
            &SecuritySettings::of(&wanted),
        );
        assert_eq!(merged.burst, config("").agent.burst, "(burst): the shorter one");
        let vault = &merged.vaults[VaultConfig::DEFAULT_NAME];
        assert_eq!(vault.cli_gate, Gate::Master);
        assert_eq!(vault.lock_after, Some(Duration::from_secs(300)));
        assert_eq!(
            vault.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
    }

    /// #208: a vault the approved settings do not have is held to the defaults, as a key the
    /// baseline does not know is, and is what `adds_vaults` reports. Keeping its own
    /// settings let a file rename `[vault]` to `[vaults.x]` with `cli_gate = "none"` and
    /// have that served before anyone approved it.
    #[test]
    fn a_vault_the_approved_settings_lack_is_reported_and_held_to_the_defaults() {
        let approved = SecuritySettings::of(&config(VAULT));
        let wanted = SecuritySettings::of(&config(
            "[vaults.default]\nserver = \"https://vault.example.com\"\n\
             [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\ncli_gate = \"none\"\n\
             lock_after = \"never\"\nrelock_on = []\n",
        ));
        assert!(SecuritySettings::adds_vaults(&approved, &wanted));
        assert!(!SecuritySettings::adds_vaults(&wanted, &approved));
        let merged = SecuritySettings::stricter(&approved, &wanted);
        assert_eq!(
            merged.vaults["work"],
            VaultSettings::defaults(),
            "(work): expected the defaults"
        );
    }

    /// #208: a name the approved settings know, reading another source, is a vault they do
    /// not know; a record without sources matches any.
    #[test]
    fn a_known_vault_name_on_another_source_is_an_added_vault() {
        let work = |path: &str| {
            format!("[vaults.work]\nkind = \"keepass\"\npath = \"{path}\"\ncli_gate = \"none\"\n")
        };
        let approved = SecuritySettings::of(&config(&work("~/work.kdbx")));
        let wanted = SecuritySettings::of(&config(&work("~/other.kdbx")));
        assert!(SecuritySettings::adds_vaults(&approved, &wanted));
        assert_eq!(
            SecuritySettings::stricter(&approved, &wanted).vaults["work"].cli_gate,
            Gate::Confirm
        );

        // A record from before the sources were recorded vouches for the label of the
        // vault whose key sealed it, and for nothing when a key file sealed it.
        let sealed_by_its_vault = SecuritySettings { sources: BTreeMap::new(), ..approved.clone() };
        assert!(
            SecuritySettings::adds_vaults(&sealed_by_its_vault, &wanted),
            "(no source, sealed by ~/work.kdbx, wanted ~/other.kdbx): expected an added vault"
        );
        let same_label = SecuritySettings {
            sources: BTreeMap::new(),
            labels: wanted.labels.clone(),
            ..approved.clone()
        };
        assert!(
            !SecuritySettings::adds_vaults(&same_label, &wanted),
            "(no source, sealed by the vault wanted): expected the vault known"
        );
        let sealed_by_a_key_file =
            SecuritySettings { sources: BTreeMap::new(), labels: BTreeMap::new(), ..approved };
        assert!(
            SecuritySettings::adds_vaults(&sealed_by_a_key_file, &wanted),
            "(no source, sealed by a key file): expected an added vault"
        );

        assert_eq!(
            changes(&work("~/work.kdbx"), &work("~/other.kdbx")),
            [row("vaults.work", "~/work.kdbx", "~/other.kdbx", true)]
        );
        let account = |email: &str| {
            format!("[vault]\nserver = \"https://vault.example.com\"\nemail = \"{email}\"\n")
        };
        assert_eq!(
            changes(&account("me@example.com"), &account("them@example.com")),
            [row(
                "vault",
                "vault.example.com (me@example.com)",
                "vault.example.com (them@example.com)",
                true
            )]
        );
        // #323: the reload dialog shows a server as the warnings do. A homoglyph host is in
        // its ASCII form, and a server written another way is a change, shown as the file
        // writes it since it reads the same reached.
        let server = |server: &str| format!("[vault]\nserver = \"{server}\"\n");
        assert_eq!(
            changes(
                &server("https://vault.example.com"),
                &server("https://v\u{430}ult.example.com")
            ),
            [row("vault", "vault.example.com", "xn--vult-53d.example.com", true)]
        );
        assert_eq!(
            changes(&server("https://vault.example.com"), &server("https://Vault.example.com:443")),
            [row("vault", "https://vault.example.com", "https://Vault.example.com:443", true)]
        );
    }

    /// Second review of #339, P2-b: a path or an email apart only in a hidden character or
    /// a look-alike letter reads alike even whole, so the reload row and its audit line
    /// spell both out.
    #[test]
    fn sources_apart_only_in_hidden_or_look_alike_characters_are_spelled_out() {
        let account = |email: &str| {
            format!("[vault]\nserver = \"https://vault.example.com\"\nemail = \"{email}\"\n")
        };
        let database =
            |path: &str| format!("[vaults.work]\nkind = \"keepass\"\npath = \"{path}\"\n");
        let cases = [
            (
                database("~/vault.kdbx"),
                database("~/vault\u{200b}.kdbx"),
                "vaults.work",
                "~/vault.kdbx",
                "~/vault\\u{200b}.kdbx",
            ),
            (
                database("~/vault.kdbx"),
                database("~/v\u{430}ult.kdbx"),
                "vaults.work",
                "~/vault.kdbx",
                "~/v\\u{430}ult.kdbx",
            ),
            (
                account("ana@example.com"),
                account("ana\u{200b}@example.com"),
                "vault",
                "https://vault.example.com (ana@example.com)",
                "https://vault.example.com (ana\\u{200b}@example.com)",
            ),
            (
                account("ana@example.com"),
                account("\u{430}na@example.com"),
                "vault",
                "https://vault.example.com (ana@example.com)",
                "https://vault.example.com (\\u{430}na@example.com)",
            ),
        ];
        for (before, after, setting, from, to) in cases {
            assert_eq!(changes(&before, &after), [row(setting, from, to, true)], "({after:?})");
            let found = setting_changes(&config(&before), &config(&after));
            assert_eq!(found[0].to_string(), format!("{setting} {from} → {to}"), "(audit line)");
        }
    }

    /// Review of #339, P1-a and P2: two sources whose cut words read alike are shown whole
    /// in the reload dialog, and the audit line keeps every source whole.
    #[test]
    fn sources_that_read_alike_cut_are_shown_whole() {
        let account = |email: &str| {
            format!("[vault]\nserver = \"https://vault.example.com\"\nemail = \"{email}\"\n")
        };
        let (before, after) = (
            format!("ana.{}x{}@example.com", "a".repeat(20), "b".repeat(20)),
            format!("ana.{}y{}@example.com", "a".repeat(20), "b".repeat(20)),
        );
        let cut = |email: &str| {
            crate::source_words::bitwarden_source_words(
                "https://vault.example.com",
                Some(email),
                Fit::Cut,
            )
        };
        assert_eq!(cut(&before), cut(&after), "(setup): expected the cut words alike");
        let found = setting_changes(&config(&account(&before)), &config(&account(&after)));
        assert_eq!(
            changes(&account(&before), &account(&after)),
            [row(
                "vault",
                &format!("vault.example.com ({before})"),
                &format!("vault.example.com ({after})"),
                true
            )]
        );
        assert_eq!(
            found[0].to_string(),
            format!("vault vault.example.com ({before}) → vault.example.com ({after})")
        );
        // Told apart when cut: the dialog shows the cut words, the audit line the whole.
        let long = format!("{}@example.com", "c".repeat(60));
        let found = setting_changes(&config(VAULT), &config(&account(&long)));
        assert_eq!(found[0].to, cut(&long));
        assert_eq!(
            found[0].to_string(),
            format!("vault vault.example.com → vault.example.com ({long})")
        );
    }

    #[test]
    fn settings_applied_to_a_file_without_a_vault_section_add_none() {
        let settings = SecuritySettings::of(&config(&format!("{VAULT}cli_gate = \"master\"\n")));
        assert_eq!(settings.applied_to(config("")).vaults, []);
        let applied = settings.applied_to(config(VAULT));
        assert_eq!(applied.vaults.first().map(|vault| vault.cli_gate), Some(Gate::Master));
    }

    #[test]
    fn a_setting_change_reads_as_one_line() {
        let change = SettingChange {
            setting: "vault.cli_gate".to_owned(),
            from: "confirm".into(),
            to: "none".into(),
            loosens: true,
            whole: None,
        };
        assert_eq!(change.to_string(), "vault.cli_gate confirm → none");
    }

    #[test]
    fn a_new_key_is_compared_with_an_entry_that_sets_only_its_path() {
        assert_eq!(new_key_changes(&default_file_key_policy()), []);
        let strict = KeyPolicy {
            gate: Gate::Passphrase,
            retain: Retention::Never,
            max_retain: Retention::Never,
            burst: false,
            ..default_file_key_policy()
        };
        assert!(new_key_changes(&strict).iter().all(|change| !change.loosens));
        let open = KeyPolicy { gate: Gate::None, ..default_file_key_policy() };
        let loosened: Vec<(PolicySetting, bool)> =
            new_key_changes(&open).iter().map(|change| (change.setting, change.loosens)).collect();
        assert_eq!(loosened, [(PolicySetting::Gate, true)]);
    }

    /// A security key entry that sets nothing but its path is no change from the defaults,
    /// so adding one asks nothing; one that drops the click, or lets forwarded requests
    /// through, is asked about like any other new key.
    #[test]
    fn a_new_security_key_is_compared_as_a_key_file_is() {
        let policy_of = |extra: &str| -> KeyPolicy {
            let config: Config =
                format!("[keys.fido]\nsource = \"security-key\"\npath = \"~/k\"\n{extra}")
                    .parse()
                    .unwrap();
            config.keys[0].source.own_policy().cloned().unwrap()
        };
        let bare = new_key_changes(&policy_of(""));
        assert!(
            bare.iter().all(|change| !change.loosens),
            "(a security key that sets only its path): expected no loosening | received: {bare:?}"
        );
        let open = new_key_changes(&policy_of("gate = \"none\"\n"));
        assert!(
            open.iter().any(|change| change.setting == PolicySetting::Gate && change.loosens),
            "(gate none on a new security key): expected a loosening gate | received: {open:?}"
        );
        let forwarded = new_key_changes(&policy_of("origins = [\"local\", \"forwarded:*\"]\n"));
        assert!(
            forwarded
                .iter()
                .any(|change| change.setting == PolicySetting::Origins && change.loosens),
            "(forwarded origins on a new security key): expected a loosening | received: {forwarded:?}"
        );
    }
}
