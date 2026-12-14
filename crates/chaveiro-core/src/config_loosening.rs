// SPDX-License-Identifier: GPL-3.0-or-later

//! What a reload of the configuration loosens outside the policies of the keys it already
//! serves: the settings of the agent and the vault, and a key that was not served before.
//!
//! A served key is compared with [`crate::policy_change::policy_changes`]. A key that was
//! not served is compared with [`default_file_key_policy`], the policy of an entry that
//! sets nothing but its path: adding a key with the defaults or stricter asks nothing.
//!
//! Settings compared, and when each one loosens:
//!
//! | setting                | looser when                                                |
//! |------------------------|------------------------------------------------------------|
//! | `agent.burst`          | "allow this process" lasts longer                          |
//! | `agent.allow_screen_capture` | it goes from `false` to `true`                     |
//! | `vault.cli_gate`       | it asks for less, as a key's `gate` does                   |
//! | `vault.lock_after`     | it is longer, or `never`                                   |
//! | `vault.relock_on`      | an event is removed                                        |
//! | `vault.clipboard_clear`| a copied secret stays longer                               |
//! | `vault.quick_unlock_max_age` | quick unlock goes on longer without the password     |
//! | `vault.quick_unlock_after_restart` | it goes from `false` to `true`                 |
//!
//! A setting the file leaves out counts at its default, so removing `[vault]` from the
//! file is read as each of its settings going back to its default.

use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;

use crate::config::{Config, VaultConfig, default_file_key_policy};
use crate::duration::format_duration;
use crate::policy::{Gate, KeyPolicy, RelockEvent};
use crate::policy_change::{PolicyChange, policy_changes};

/// How the `purpose` of the audit record of a loosening reload starts, before its changes:
/// it tells the record from the one of a policy edit, which has the same action.
pub const RELOAD_PURPOSE_PREFIX: &str = "reload: ";

/// One setting outside the keys that differs between two configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingChange {
    /// The setting as the file names it, table first: `vault.cli_gate`.
    pub setting: &'static str,
    /// Its value before, as the configuration writes it.
    pub from: String,
    /// Its value after.
    pub to: String,
    /// True when the new value asks for less or keeps a secret at hand for longer.
    pub loosens: bool,
}

impl fmt::Display for SettingChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} → {}", self.setting, self.from, self.to)
    }
}

/// The settings outside the keys that differ from `old` to `new`, in the order of the
/// table in the module docs.
#[must_use]
pub fn setting_changes(old: &Config, new: &Config) -> Vec<SettingChange> {
    let (old_vault, new_vault) = (VaultSettings::of(old), VaultSettings::of(new));
    let mut changes = Vec::new();
    let mut compare = |setting, from: String, to: String, loosens: bool| {
        if from != to {
            changes.push(SettingChange { setting, from, to, loosens });
        }
    };
    compare(
        "agent.burst",
        format_duration(old.agent.burst),
        format_duration(new.agent.burst),
        new.agent.burst > old.agent.burst,
    );
    // Screenshots and screen sharing that capture the dialog and the window record what
    // they show: a revealed field, what is being approved.
    compare(
        "agent.allow_screen_capture",
        old.agent.allow_screen_capture.to_string(),
        new.agent.allow_screen_capture.to_string(),
        new.agent.allow_screen_capture && !old.agent.allow_screen_capture,
    );
    compare(
        "vault.cli_gate",
        old_vault.cli_gate.to_string(),
        new_vault.cli_gate.to_string(),
        new_vault.cli_gate.strictness() <= old_vault.cli_gate.strictness(),
    );
    compare(
        "vault.lock_after",
        lock_after_text(old_vault.lock_after),
        lock_after_text(new_vault.lock_after),
        // `None` never locks: it is longer than any duration.
        new_vault.lock_after.unwrap_or(Duration::MAX)
            > old_vault.lock_after.unwrap_or(Duration::MAX),
    );
    compare(
        "vault.relock_on",
        events_text(&old_vault.relock_on),
        events_text(&new_vault.relock_on),
        !old_vault.relock_on.is_subset(&new_vault.relock_on),
    );
    compare(
        "vault.clipboard_clear",
        format_duration(old_vault.clipboard_clear),
        format_duration(new_vault.clipboard_clear),
        new_vault.clipboard_clear > old_vault.clipboard_clear,
    );
    compare(
        "vault.quick_unlock_max_age",
        format_duration(old_vault.quick_unlock_max_age),
        format_duration(new_vault.quick_unlock_max_age),
        new_vault.quick_unlock_max_age > old_vault.quick_unlock_max_age,
    );
    compare(
        "vault.quick_unlock_after_restart",
        old_vault.quick_unlock_after_restart.to_string(),
        new_vault.quick_unlock_after_restart.to_string(),
        new_vault.quick_unlock_after_restart && !old_vault.quick_unlock_after_restart,
    );
    changes
}

/// How the policy of a key that was not served before differs from the policy of an entry
/// that sets nothing but its path. Empty when it is the same.
#[must_use]
pub fn new_key_changes(policy: &KeyPolicy) -> Vec<PolicyChange> {
    policy_changes(&default_file_key_policy(), policy)
}

/// The vault settings of a configuration, each at its default when the file leaves it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSettings {
    /// `vault.cli_gate`.
    pub cli_gate: Gate,
    /// `vault.lock_after`; `None` is `never`.
    pub lock_after: Option<Duration>,
    /// `vault.relock_on`.
    pub relock_on: BTreeSet<RelockEvent>,
    /// `vault.clipboard_clear`.
    pub clipboard_clear: Duration,
    /// `vault.quick_unlock_max_age`.
    pub quick_unlock_max_age: Duration,
    /// `vault.quick_unlock_after_restart`.
    pub quick_unlock_after_restart: bool,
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
        }
    }

    /// The vault settings `config` has, or the defaults when it has no `[vault]` section.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        config.vault.as_ref().map_or_else(
            || Self {
                cli_gate: Gate::Confirm,
                lock_after: Some(VaultConfig::DEFAULT_LOCK_AFTER),
                relock_on: RelockEvent::defaults(),
                clipboard_clear: VaultConfig::DEFAULT_CLIPBOARD_CLEAR,
                quick_unlock_max_age: VaultConfig::DEFAULT_QUICK_UNLOCK_MAX_AGE,
                quick_unlock_after_restart: VaultConfig::DEFAULT_QUICK_UNLOCK_AFTER_RESTART,
            },
            |vault| Self {
                cli_gate: vault.cli_gate,
                lock_after: vault.lock_after,
                relock_on: vault.relock_on.clone(),
                clipboard_clear: vault.clipboard_clear,
                quick_unlock_max_age: vault.quick_unlock_max_age,
                quick_unlock_after_restart: vault.quick_unlock_after_restart,
            },
        )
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
    /// The `[vault]` settings, at their defaults when there is no section.
    pub vault: VaultSettings,
}

impl SecuritySettings {
    /// What `config` sets.
    #[must_use]
    pub fn of(config: &Config) -> Self {
        Self {
            burst: config.agent.burst,
            allow_screen_capture: config.agent.allow_screen_capture,
            vault: VaultSettings::of(config),
        }
    }

    /// The settings no looser than `approved` or `wanted`.
    #[must_use]
    pub fn stricter(approved: &Self, wanted: &Self) -> Self {
        Self {
            burst: approved.burst.min(wanted.burst),
            allow_screen_capture: approved.allow_screen_capture && wanted.allow_screen_capture,
            vault: VaultSettings::stricter(&approved.vault, &wanted.vault),
        }
    }

    /// `config` with these settings in place of its own. A configuration with no `[vault]`
    /// section keeps none: the settings of a vault that is not there change nothing.
    #[must_use]
    pub fn applied_to(&self, mut config: Config) -> Config {
        config.agent.burst = self.burst;
        config.agent.allow_screen_capture = self.allow_screen_capture;
        if let Some(vault) = config.vault.as_mut() {
            vault.cli_gate = self.vault.cli_gate;
            vault.lock_after = self.vault.lock_after;
            vault.relock_on.clone_from(&self.vault.relock_on);
            vault.clipboard_clear = self.vault.clipboard_clear;
            vault.quick_unlock_max_age = self.vault.quick_unlock_max_age;
            vault.quick_unlock_after_restart = self.vault.quick_unlock_after_restart;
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

    fn changes(old: &str, new: &str) -> Vec<(&'static str, String, String, bool)> {
        setting_changes(&config(old), &config(new))
            .into_iter()
            .map(|change| (change.setting, change.from, change.to, change.loosens))
            .collect()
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
        ];
        for (setting, old, new, loosens) in rows {
            // Agent settings are whole files; vault ones go under one [vault] table.
            let whole = |text: &str| {
                if text.starts_with('[') { text.to_owned() } else { format!("{VAULT}{text}") }
            };
            let received = changes(&whole(old), &whole(new));
            assert_eq!(
                received.iter().map(|change| (change.0, change.3)).collect::<Vec<_>>(),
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
                ("vault.cli_gate", "master".to_owned(), "confirm".to_owned(), true),
                ("vault.lock_after", "5m".to_owned(), "15m".to_owned(), true),
            ]
        );
        assert_eq!(changes(VAULT, ""), []);
        // Turning it back on by leaving the setting out is a loosening too.
        let off = format!("{VAULT}quick_unlock_after_restart = false\n");
        assert_eq!(
            changes(&off, VAULT),
            [("vault.quick_unlock_after_restart", "false".to_owned(), "true".to_owned(), true)]
        );
    }

    /// The stricter settings of two files differ from neither by a loosening, whichever way
    /// round they come.
    #[test]
    fn the_stricter_settings_loosen_nothing_against_either_side() {
        let strict = format!(
            "[agent]\nburst = \"30s\"\nallow_screen_capture = false\n{VAULT}cli_gate = \"master\"\nlock_after = \"5m\"\n\
             relock_on = [\"screen-lock\"]\nclipboard_clear = \"10s\"\n\
             quick_unlock_max_age = \"1d\"\nquick_unlock_after_restart = false\n"
        );
        let loose = format!(
            "[agent]\nburst = \"5m\"\nallow_screen_capture = true\n{VAULT}cli_gate = \"none\"\nlock_after = \"never\"\n\
             relock_on = [\"suspend\"]\nclipboard_clear = \"5m\"\n\
             quick_unlock_max_age = \"30d\"\nquick_unlock_after_restart = true\n"
        );
        for (approved, wanted) in [(&strict, &loose), (&loose, &strict), (&strict, &strict)] {
            let (approved, wanted) = (config(approved), config(wanted));
            let merged = SecuritySettings::stricter(
                &SecuritySettings::of(&approved),
                &SecuritySettings::of(&wanted),
            )
            .applied_to(wanted.clone());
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
        assert_eq!(merged.vault.cli_gate, Gate::Master);
        assert_eq!(merged.vault.lock_after, Some(Duration::from_secs(300)));
        assert_eq!(
            merged.vault.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
    }

    #[test]
    fn settings_applied_to_a_file_without_a_vault_section_add_none() {
        let settings = SecuritySettings::of(&config(&format!("{VAULT}cli_gate = \"master\"\n")));
        assert_eq!(settings.applied_to(config("")).vault, None);
        let applied = settings.applied_to(config(VAULT));
        assert_eq!(applied.vault.map(|vault| vault.cli_gate), Some(Gate::Master));
    }

    #[test]
    fn a_setting_change_reads_as_one_line() {
        let change = SettingChange {
            setting: "vault.cli_gate",
            from: "confirm".into(),
            to: "none".into(),
            loosens: true,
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
}
