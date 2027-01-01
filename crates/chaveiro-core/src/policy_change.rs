// SPDX-License-Identifier: GPL-3.0-or-later

//! What a policy edit changes, setting by setting, and whether each change loosens the key.
//!
//! "Looser" means the key asks for less or reaches further. Per setting:
//!
//! | setting      | looser when                                                        |
//! |--------------|--------------------------------------------------------------------|
//! | `gate`       | it asks for less: `none` < `confirm` < `passphrase` = `master`     |
//! | `retain`     | it is longer: `never` < a duration < a longer one < `session`       |
//! | `max_retain` | as `retain`                                                        |
//! | `relock_on`  | an event is removed                                                |
//! | `origins`    | a rule is added, even one another rule seems to cover              |
//! | `prompt`     | `gui-only` becomes `any`                                           |
//! | `burst`      | `false` becomes `true`, under a gate that asked before and after   |
//!
//! A setting that changes what another one means is judged with that other setting. A
//! `burst` has no effect under `gate = "none"`, so turning it on while the gate goes from
//! `none` to a gate that asks is stricter, not looser (see [`policy_changes`]). `retain`,
//! `max_retain` and `prompt` stay judged alone even under `gate = "none"`: a key that is
//! protected is still asked for its passphrase when it unlocks, and that dialog offers the
//! retention and honours `gui-only`. The comparison sees only policies, not whether a key
//! is protected, so it assumes the setting matters.
//!
//! A change that goes both ways, such as an origin swapped for another, loosens: the
//! classification errs on the side that asks for the stronger approval. So does a gate
//! swapped for one of the same strictness.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use crate::config::ConfigError;
use crate::policy::{
    Gate, KeyPolicy, OriginRule, PromptMode, RelockEvent, Retention, format_sign_session,
    parse_sign_session,
};

/// One setting of a key's policy, by the name the configuration gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicySetting {
    /// `gate`.
    Gate,
    /// `retain`.
    Retain,
    /// `max_retain`.
    MaxRetain,
    /// `relock_on`.
    RelockOn,
    /// `origins`.
    Origins,
    /// `prompt`.
    Prompt,
    /// `burst`.
    Burst,
    /// `sign_session`.
    SignSession,
}

impl PolicySetting {
    /// Every setting, in the order the configuration documents them.
    pub const ALL: [Self; 8] = [
        Self::Gate,
        Self::Retain,
        Self::MaxRetain,
        Self::RelockOn,
        Self::Origins,
        Self::Prompt,
        Self::Burst,
        Self::SignSession,
    ];

    /// Whether the setting means anything for a security key. Its device signs after each
    /// touch, so nothing is unlocked, kept or locked again: `retain`, `max_retain` and
    /// `relock_on` never apply. The configuration refuses them on a `source =
    /// "security-key"` entry, and the window leaves their controls out, both by this answer.
    /// (`gate` applies with fewer values: see [`Gate::SECURITY_KEY`].)
    #[must_use]
    pub const fn applies_to_security_key(self) -> bool {
        match self {
            Self::Gate | Self::Origins | Self::Prompt | Self::Burst | Self::SignSession => true,
            Self::Retain | Self::MaxRetain | Self::RelockOn => false,
        }
    }

    /// The key the configuration file writes it under.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gate => "gate",
            Self::Retain => "retain",
            Self::MaxRetain => "max_retain",
            Self::RelockOn => "relock_on",
            Self::Origins => "origins",
            Self::Prompt => "prompt",
            Self::Burst => "burst",
            Self::SignSession => "sign_session",
        }
    }

    /// The value of this setting in `policy`, as the configuration writes it. Lists are
    /// written `[a, b]`.
    #[must_use]
    pub fn value_in(self, policy: &KeyPolicy) -> String {
        let list = |items: Vec<String>| format!("[{}]", items.join(", "));
        match self {
            Self::Gate => policy.gate.to_string(),
            Self::Retain => policy.retain.to_string(),
            Self::MaxRetain => policy.max_retain.to_string(),
            Self::RelockOn => list(policy.relock_on.iter().map(ToString::to_string).collect()),
            Self::Origins => list(policy.origins.iter().map(ToString::to_string).collect()),
            Self::Prompt => policy.prompt.to_string(),
            Self::Burst => policy.burst.to_string(),
            Self::SignSession => format_sign_session(policy.sign_session),
        }
    }
}

impl fmt::Display for PolicySetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One setting that differs between two policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChange {
    /// Which setting.
    pub setting: PolicySetting,
    /// Its value before, as the configuration writes it.
    pub from: String,
    /// Its value after.
    pub to: String,
    /// True when the new value asks for less or reaches further. See the module docs.
    pub loosens: bool,
}

impl fmt::Display for PolicyChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} → {}", self.setting, self.from, self.to)
    }
}

/// The settings that differ from `old` to `new`, in [`PolicySetting::ALL`] order. Origins
/// that differ only in order are the same origins.
#[must_use]
pub fn policy_changes(old: &KeyPolicy, new: &KeyPolicy) -> Vec<PolicyChange> {
    PolicySetting::ALL
        .into_iter()
        .filter_map(|setting| {
            let loosens = match setting {
                Setting::Gate if old.gate != new.gate => {
                    new.gate.strictness() <= old.gate.strictness()
                }
                Setting::Retain if old.retain != new.retain => new.retain > old.retain,
                Setting::MaxRetain if old.max_retain != new.max_retain => {
                    new.max_retain > old.max_retain
                }
                Setting::RelockOn if old.relock_on != new.relock_on => {
                    !old.relock_on.is_subset(&new.relock_on)
                }
                Setting::Origins if !same_origins(&old.origins, &new.origins) => {
                    !new.origins.iter().all(|rule| old.origins.contains(rule))
                }
                Setting::Prompt if old.prompt != new.prompt => new.prompt == PromptMode::Any,
                Setting::Burst if old.burst != new.burst => burst_loosens(old, new),
                Setting::SignSession if old.sign_session != new.sign_session => {
                    // As a burst: under a gate that asks nothing the value does nothing.
                    new.sign_session > old.sign_session
                        && old.gate != Gate::None
                        && new.gate != Gate::None
                }
                _ => return None,
            };
            Some(PolicyChange {
                setting,
                from: setting.value_in(old),
                to: setting.value_in(new),
                loosens,
            })
        })
        .collect()
}

use PolicySetting as Setting;

/// Whether a changed `burst` loosens the key, judged by what the pair (gate, burst) allows
/// rather than by the flag alone.
///
/// A burst lets the same process skip the approval for a short time after one approval, so
/// it means something only where the gate asks. Under `gate = "none"` nothing is asked and
/// the flag does nothing. Hence a burst that turns on loosens only when the gate before the
/// change asked, and the gate after it still asks: going from no approval at all to one
/// approval with a burst is stricter, however the burst default moved with the gate. Turning
/// a burst off never loosens, and neither does a change under a gate that does not ask.
fn burst_loosens(old: &KeyPolicy, new: &KeyPolicy) -> bool {
    !old.burst && new.burst && old.gate != Gate::None && new.gate != Gate::None
}

/// The policy that asks for at least as much as `approved` and as `wanted`, setting by
/// setting: the stricter gate, the shorter retentions, the events of both, the origins both
/// allow, in the order of `wanted`, `gui-only` if either says so, and a burst only when every
/// side whose gate asks offers one. A side whose gate asks nothing has no say on the burst,
/// since the flag does nothing there (as `burst_loosens` judges it): without that, a file that
/// turned the gate off would also turn the approved burst off, and putting the approved file
/// back would read as a burst turned on. Where neither asks, `wanted` keeps its flag, so a
/// `wanted` that loosens nothing comes back as it is.
///
/// It is what a restart serves until the user approves what the file loosens:
/// `policy_changes(approved, &merged)` and `policy_changes(wanted, &merged)` list no
/// loosening, with one exception. Two gates of the same strictness (`passphrase` and
/// `master`) cannot both be kept, so `approved` wins, and the comparison of `wanted` with
/// the result reports that gate as loosening, as it does for any swap between them.
///
/// Origins that no rule of both allows leave no origin at all: the key is served and no
/// request is allowed to use it, which is the strictest thing a policy can say.
#[must_use]
pub fn stricter_policy(approved: &KeyPolicy, wanted: &KeyPolicy) -> KeyPolicy {
    let gate = if wanted.gate.strictness() > approved.gate.strictness() {
        wanted.gate
    } else {
        approved.gate
    };
    KeyPolicy {
        gate,
        retain: approved.retain.min(wanted.retain),
        max_retain: approved.max_retain.min(wanted.max_retain),
        relock_on: approved.relock_on.union(&wanted.relock_on).copied().collect(),
        origins: wanted
            .origins
            .iter()
            .filter(|rule| approved.origins.contains(rule))
            .cloned()
            .collect(),
        prompt: if approved.prompt == PromptMode::GuiOnly || wanted.prompt == PromptMode::GuiOnly {
            PromptMode::GuiOnly
        } else {
            PromptMode::Any
        },
        burst: stricter_burst(approved, wanted),
        sign_session: stricter_sign_session(approved, wanted),
    }
}

/// The signing session of [`stricter_policy`]: the shortest of the sides whose gate asks,
/// as [`stricter_burst`] decides for a burst.
fn stricter_sign_session(approved: &KeyPolicy, wanted: &KeyPolicy) -> Duration {
    let asks = |policy: &KeyPolicy| policy.gate != Gate::None;
    match (asks(approved), asks(wanted)) {
        (true, false) => approved.sign_session,
        (false, _) => wanted.sign_session,
        (true, true) => approved.sign_session.min(wanted.sign_session),
    }
}

/// The burst of [`stricter_policy`]: the flags of the sides whose gate asks, all of which
/// have to offer it. With no side that asks, the flag means nothing and `wanted` keeps its own.
fn stricter_burst(approved: &KeyPolicy, wanted: &KeyPolicy) -> bool {
    let asks = |policy: &KeyPolicy| policy.gate != Gate::None;
    match (asks(approved), asks(wanted)) {
        (true, false) => approved.burst,
        (false, _) => wanted.burst,
        (true, true) => approved.burst && wanted.burst,
    }
}

/// True when both lists hold the same rules, in any order.
#[must_use]
pub fn same_origins(one: &[OriginRule], other: &[OriginRule]) -> bool {
    one.iter().all(|rule| other.contains(rule)) && other.iter().all(|rule| one.contains(rule))
}

/// The changes as one line for the audit log: `gate confirm → none; retain 8h → session`.
#[must_use]
pub fn changes_line(changes: &[PolicyChange]) -> String {
    changes.iter().map(ToString::to_string).collect::<Vec<_>>().join("; ")
}

/// Each setting whose value the others do not allow, with the message that says so. The
/// configuration file and a client's edit are held to these rules alike.
///
/// A signing session under `gate = "none"` is not among them: it has no effect there, and
/// refusing it would keep a file from loading when its gate is turned off.
pub(crate) fn settings_at_odds(
    gate: Gate,
    retain: Retention,
    max_retain: Retention,
    sign_session: Duration,
) -> Vec<(PolicySetting, String)> {
    let mut found = Vec::new();
    if retain > max_retain {
        let message =
            format!("expected at most max_retain ({max_retain}) | received: \"{retain}\"");
        found.push((Setting::Retain, message));
    }
    if gate.retypes_secret() {
        let mut refuse = |setting, expected, received: String| {
            let message = format!(
                "expected {expected} with gate = \"{gate}\" (the key is asked for on every use) | \
                 received: \"{received}\""
            );
            found.push((setting, message));
        };
        for (setting, value) in [(Setting::Retain, retain), (Setting::MaxRetain, max_retain)] {
            if value != Retention::Never {
                refuse(setting, "never", value.to_string());
            }
        }
        if !sign_session.is_zero() {
            refuse(Setting::SignSession, "off", format_sign_session(sign_session));
        }
    }
    found
}

/// A policy as a client sends it: every setting, each value in configuration syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyText<'a> {
    /// `none`, `confirm`, `passphrase` or `master`.
    pub gate: &'a str,
    /// `never`, a duration, or `session`.
    pub retain: &'a str,
    /// As `retain`.
    pub max_retain: &'a str,
    /// Session events.
    pub relock_on: &'a [String],
    /// Origin rules.
    pub origins: &'a [String],
    /// Only the graphical prompter may approve.
    pub gui_only: bool,
    /// The dialog offers "allow this process".
    pub burst: bool,
    /// `off` or a duration, see [`parse_sign_session`].
    pub sign_session: &'a str,
}

impl PolicyText<'_> {
    /// Parses every value with the parsers the configuration uses, collecting every
    /// problem. Each is located as `keys.<key>.<setting>`, as a configuration error is.
    ///
    /// # Errors
    ///
    /// Every value that does not parse, and an empty `origins`.
    pub fn parse(&self, key: &str) -> Result<KeyPolicy, Vec<ConfigError>> {
        let mut problems = Vec::new();
        let mut at = |setting: PolicySetting, message: String| {
            problems.push(ConfigError { location: format!("keys.{key}.{setting}"), message });
        };
        let gate = Gate::from_str(self.gate).map_err(|message| at(Setting::Gate, message)).ok();
        let retain =
            Retention::from_str(self.retain).map_err(|message| at(Setting::Retain, message)).ok();
        let max_retain = Retention::from_str(self.max_retain)
            .map_err(|message| at(Setting::MaxRetain, message))
            .ok();
        let sign_session = parse_sign_session(self.sign_session)
            .map_err(|message| at(Setting::SignSession, message))
            .ok();
        let mut relock_on = BTreeSet::new();
        for (index, event) in self.relock_on.iter().enumerate() {
            match RelockEvent::from_str(event) {
                Ok(event) => {
                    relock_on.insert(event);
                }
                Err(message) => problems.push(ConfigError {
                    location: format!("keys.{key}.relock_on[{index}]"),
                    message,
                }),
            }
        }
        let mut origins = Vec::new();
        for (index, origin) in self.origins.iter().enumerate() {
            match OriginRule::from_str(origin) {
                // A rule written twice is one rule.
                Ok(rule) if origins.contains(&rule) => {}
                Ok(rule) => origins.push(rule),
                Err(message) => problems.push(ConfigError {
                    location: format!("keys.{key}.origins[{index}]"),
                    message,
                }),
            }
        }
        if self.origins.is_empty() {
            problems.push(ConfigError {
                location: format!("keys.{key}.origins"),
                message: "expected at least one origin | received: []".to_owned(),
            });
        }
        // The rules the configuration applies between settings, with its words.
        if let (Some(gate), Some(retain), Some(max_retain)) = (gate, retain, max_retain) {
            let mut at = |setting: PolicySetting, message: String| {
                problems.push(ConfigError { location: format!("keys.{key}.{setting}"), message });
            };
            let sign_session = sign_session.unwrap_or_default();
            for (setting, message) in settings_at_odds(gate, retain, max_retain, sign_session) {
                at(setting, message);
            }
        }
        match (gate, retain, max_retain) {
            (Some(gate), Some(retain), Some(max_retain)) if problems.is_empty() => Ok(KeyPolicy {
                gate,
                retain,
                max_retain,
                relock_on,
                origins,
                prompt: if self.gui_only { PromptMode::GuiOnly } else { PromptMode::Any },
                burst: self.burst,
                sign_session: sign_session.unwrap_or_default(),
            }),
            _ => Err(problems),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn settings_the_gate_does_not_allow_are_each_named_and_a_session_without_a_gate_is_not() {
        let hour = Duration::from_secs(3600);
        let at_odds = |gate, retain, max_retain| {
            let found = settings_at_odds(gate, retain, max_retain, hour);
            found.into_iter().map(|(setting, _)| setting).collect::<Vec<_>>()
        };
        let (never, kept) = (Retention::Never, Retention::For(hour));
        assert_eq!(at_odds(Gate::Confirm, kept, kept), []);
        assert_eq!(at_odds(Gate::None, never, kept), [], "(no gate): expected no objection");
        assert_eq!(at_odds(Gate::Confirm, Retention::Session, kept), [PolicySetting::Retain]);
        assert_eq!(at_odds(Gate::Master, never, never), [PolicySetting::SignSession]);
        assert_eq!(
            at_odds(Gate::Passphrase, kept, kept),
            [PolicySetting::Retain, PolicySetting::MaxRetain, PolicySetting::SignSession]
        );
    }

    fn confirm_policy() -> KeyPolicy {
        KeyPolicy {
            gate: Gate::Confirm,
            retain: Retention::For(Duration::from_secs(8 * 3600)),
            max_retain: Retention::For(Duration::from_secs(8 * 3600)),
            relock_on: BTreeSet::from([RelockEvent::ScreenLock]),
            origins: vec![OriginRule::Local, OriginRule::Wsl],
            prompt: PromptMode::GuiOnly,
            burst: false,
            sign_session: std::time::Duration::ZERO,
        }
    }

    fn rules(texts: &[&str]) -> Vec<OriginRule> {
        texts.iter().map(|text| text.parse().unwrap()).collect()
    }

    /// One row per edge of the ordering: what changes, and whether it loosens.
    #[test]
    fn each_change_is_classified_by_the_documented_ordering() {
        type Edit = fn(&mut KeyPolicy);
        const LOOSENS: Option<bool> = Some(true);
        const TIGHTENS: Option<bool> = Some(false);
        const NO_CHANGE: Option<bool> = None;
        let hours = |hours: u64| Retention::For(Duration::from_secs(hours * 3600));
        let rows: Vec<(&str, Edit, Option<bool>)> = vec![
            ("gate confirm → none", |p| p.gate = Gate::None, LOOSENS),
            ("gate confirm → passphrase", |p| p.gate = Gate::Passphrase, TIGHTENS),
            ("gate confirm → master", |p| p.gate = Gate::Master, TIGHTENS),
            ("retain 8h → session", |p| p.retain = Retention::Session, LOOSENS),
            (
                "retain 8h → 8h 1s",
                |p| p.retain = Retention::For(Duration::from_secs(8 * 3600 + 1)),
                LOOSENS,
            ),
            ("retain 8h → 1h", |p| p.retain = Retention::For(Duration::from_secs(3600)), TIGHTENS),
            ("retain 8h → never", |p| p.retain = Retention::Never, TIGHTENS),
            ("max_retain 8h → session", |p| p.max_retain = Retention::Session, LOOSENS),
            ("max_retain 8h → never", |p| p.max_retain = Retention::Never, TIGHTENS),
            (
                "relock_on + suspend",
                |p| {
                    p.relock_on.insert(RelockEvent::Suspend);
                },
                TIGHTENS,
            ),
            (
                "relock_on − screen-lock",
                |p| {
                    p.relock_on.remove(&RelockEvent::ScreenLock);
                },
                LOOSENS,
            ),
            (
                "relock_on screen-lock swapped for logout",
                |p| p.relock_on = BTreeSet::from([RelockEvent::Logout]),
                LOOSENS,
            ),
            (
                "origins + forwarded:*",
                |p| p.origins.push(OriginRule::ForwardedHost("*".into())),
                LOOSENS,
            ),
            ("origins + unknown", |p| p.origins.push(OriginRule::Unknown), LOOSENS),
            ("origins − wsl", |p| p.origins = vec![OriginRule::Local], TIGHTENS),
            (
                "origins wsl swapped for unknown",
                |p| p.origins = vec![OriginRule::Local, OriginRule::Unknown],
                LOOSENS,
            ),
            (
                "origins reordered",
                |p| p.origins = vec![OriginRule::Wsl, OriginRule::Local],
                NO_CHANGE,
            ),
            ("prompt gui-only → any", |p| p.prompt = PromptMode::Any, LOOSENS),
            ("burst false → true", |p| p.burst = true, LOOSENS),
            ("burst stays false", |p| p.burst = false, NO_CHANGE),
        ];
        for (label, edit, expected) in rows {
            let old = confirm_policy();
            let mut new = old.clone();
            edit(&mut new);
            let received: Vec<bool> =
                policy_changes(&old, &new).iter().map(|change| change.loosens).collect();
            assert_eq!(
                received,
                Vec::from_iter(expected),
                "({label}): expected loosens = {expected:?} | received: {received:?}"
            );
        }
        // Two changes at once: one tightening setting does not hide a loosening one.
        let mixed = KeyPolicy { gate: Gate::Passphrase, max_retain: hours(24), ..confirm_policy() };
        let loosens: Vec<(PolicySetting, bool)> = policy_changes(&confirm_policy(), &mixed)
            .iter()
            .map(|change| (change.setting, change.loosens))
            .collect();
        assert_eq!(loosens, [(Setting::Gate, false), (Setting::MaxRetain, true)]);
    }

    /// Every gate before and after, with the burst turning on, off, or staying: what each
    /// change reports. The burst loosens only when it turns on and the gate asked both
    /// before and after (issue: `none` → `confirm` turned it on by default and was read as
    /// loosening). The gate entry follows its own ordering and never depends on the burst.
    #[test]
    fn burst_loosens_only_under_a_gate_that_asks_before_and_after() {
        use Gate::{Confirm as C, Master as M, None as N, Passphrase as P};
        // (gate before, gate after, gate entry loosens, burst false → true loosens)
        let rows: [(Gate, Gate, Option<bool>, bool); 16] = [
            (N, N, None, false),
            (N, C, Some(false), false),
            (N, P, Some(false), false),
            (N, M, Some(false), false),
            (C, N, Some(true), false),
            (C, C, None, true),
            (C, P, Some(false), true),
            (C, M, Some(false), true),
            (P, N, Some(true), false),
            (P, C, Some(true), true),
            (P, P, None, true),
            (P, M, Some(true), true),
            (M, N, Some(true), false),
            (M, C, Some(true), true),
            (M, P, Some(true), true),
            (M, M, None, true),
        ];
        let policy = |gate, burst| KeyPolicy { gate, burst, ..confirm_policy() };
        let report = |old: &KeyPolicy, new: &KeyPolicy, setting| {
            policy_changes(old, new)
                .into_iter()
                .find(|change| change.setting == setting)
                .map(|change| change.loosens)
        };
        for (before, after, gate_loosens, burst_on_loosens) in rows {
            let label = format!("gate {before} → {after}");
            // Same-strictness swaps (passphrase ↔ master) loosen by the module's rule, and
            // an unchanged gate has no entry.
            let gate_entry = report(&policy(before, false), &policy(after, false), Setting::Gate);
            assert_eq!(gate_entry, gate_loosens, "({label}): gate entry");

            let turned_on = report(&policy(before, false), &policy(after, true), Setting::Burst);
            assert_eq!(
                turned_on,
                Some(burst_on_loosens),
                "({label}, burst false → true): expected loosens = {burst_on_loosens} | received: {turned_on:?}"
            );
            let turned_off = report(&policy(before, true), &policy(after, false), Setting::Burst);
            assert_eq!(
                turned_off,
                Some(false),
                "({label}, burst true → false): expected loosens = false | received: {turned_off:?}"
            );
            let kept = report(&policy(before, true), &policy(after, true), Setting::Burst);
            assert_eq!(kept, None, "({label}, burst true → true): expected no burst entry");
        }
    }

    /// The reported case: a gate that starts asking, with the burst default following it.
    #[test]
    fn a_gate_that_starts_asking_loosens_nothing_although_its_burst_default_turns_on() {
        let free = KeyPolicy {
            gate: Gate::None,
            retain: Retention::Session,
            max_retain: Retention::Session,
            burst: false,
            ..confirm_policy()
        };
        let asking = KeyPolicy { gate: Gate::Confirm, burst: true, ..confirm_policy() };
        let changes = policy_changes(&free, &asking);
        let settings: Vec<PolicySetting> = changes.iter().map(|change| change.setting).collect();
        assert_eq!(
            settings,
            [Setting::Gate, Setting::Retain, Setting::MaxRetain, Setting::Burst],
            "the burst change stays listed"
        );
        assert!(
            changes.iter().all(|change| !change.loosens),
            "(none → confirm): expected no change to loosen | received: {changes:?}"
        );
    }

    /// Found in a live run: a restart with a file that turned a key's gate off served the key
    /// with its burst off too, since the file's burst was off. Putting the approved file back
    /// then read as a burst turned on, and `chaveiro reload` asked for an approval to return
    /// to what the user had approved.
    #[test]
    fn a_file_that_turned_the_gate_off_does_not_take_the_approved_burst_away() {
        let approved = KeyPolicy { burst: true, ..confirm_policy() };
        let gate_off = KeyPolicy {
            gate: Gate::None,
            retain: Retention::Session,
            max_retain: Retention::Session,
            burst: false,
            ..confirm_policy()
        };
        for (label, served) in [
            ("approved, then the file", stricter_policy(&approved, &gate_off)),
            ("the file, then approved", stricter_policy(&gate_off, &approved)),
        ] {
            assert_eq!(served.gate, Gate::Confirm, "({label}): expected the gate that asks");
            assert!(served.burst, "({label}): expected the approved burst | received: off");
            let loosened: Vec<String> = policy_changes(&served, &approved)
                .iter()
                .filter(|change| change.loosens)
                .map(ToString::to_string)
                .collect();
            assert!(
                loosened.is_empty(),
                "({label}, putting the approved policy back): expected nothing loosened | \
                 received: {loosened:?}"
            );
        }
    }

    /// The other half: a side that asks and offers no burst still takes it away, and two
    /// sides that ask need both to offer one.
    #[test]
    fn a_side_that_asks_and_offers_no_burst_still_takes_it_away() {
        let with_burst = KeyPolicy { burst: true, ..confirm_policy() };
        let without_burst = KeyPolicy { burst: false, ..confirm_policy() };
        assert!(!stricter_policy(&with_burst, &without_burst).burst);
        assert!(!stricter_policy(&without_burst, &with_burst).burst);
        assert!(stricter_policy(&with_burst, &with_burst).burst);
    }

    /// A start holds a file back when this differs from what the file says, so a file that
    /// loosens nothing has to come back as written.
    #[test]
    fn a_file_that_loosens_nothing_comes_back_as_written() {
        let origins = |rules: &[&str]| rules.iter().map(|rule| rule.parse().unwrap()).collect();
        let approved = KeyPolicy { origins: origins(&["local", "wsl"]), ..confirm_policy() };
        let reordered = KeyPolicy { origins: origins(&["wsl", "local"]), ..confirm_policy() };
        let free = |burst, hours: u64| KeyPolicy {
            gate: Gate::None,
            burst,
            sign_session: Duration::from_secs(hours * 3600),
            ..confirm_policy()
        };
        for (what, approved, wanted) in [
            ("origins in another order", approved, reordered),
            ("a burst under a gate that asks nothing", free(false, 0), free(true, 0)),
            ("no burst under a gate that asks nothing", free(true, 0), free(false, 0)),
            ("a signing session under a gate that asks nothing", free(false, 1), free(false, 8)),
        ] {
            let changes = policy_changes(&approved, &wanted);
            assert!(!changes.iter().any(|change| change.loosens), "({what}): {changes:?}");
            assert_eq!(stricter_policy(&approved, &wanted), wanted, "({what})");
        }
    }

    #[test]
    fn a_gate_of_the_same_strictness_counts_as_loosening() {
        let master = KeyPolicy { gate: Gate::Master, ..confirm_policy() };
        let passphrase = KeyPolicy { gate: Gate::Passphrase, ..confirm_policy() };
        let changes = policy_changes(&master, &passphrase);
        assert_eq!(changes.len(), 1, "received: {changes:?}");
        assert!(
            changes[0].loosens,
            "(gate master → passphrase): expected loosens | received: tightens"
        );
    }

    #[test]
    fn changes_are_listed_in_configuration_order_with_their_values() {
        let old = confirm_policy();
        let new = KeyPolicy {
            gate: Gate::None,
            retain: Retention::Session,
            origins: rules(&["local", "wsl", "forwarded:*.example.com"]),
            ..confirm_policy()
        };
        assert_eq!(
            changes_line(&policy_changes(&old, &new)),
            "gate confirm → none; retain 8h → session; origins [local, wsl] → [local, wsl, forwarded:*.example.com]"
        );
    }

    /// Every edit of the table above, loosening or tightening, applied to the base policy
    /// and set against it in both orders: whatever the pair, the result loosens neither.
    #[test]
    fn the_stricter_policy_loosens_nothing_against_either_side() {
        type Edit = fn(&mut KeyPolicy);
        let edits: Vec<(&str, Edit)> = vec![
            ("gate none", |p| p.gate = Gate::None),
            ("gate passphrase", |p| {
                p.gate = Gate::Passphrase;
                p.retain = Retention::Never;
                p.max_retain = Retention::Never;
            }),
            ("retain session", |p| {
                p.retain = Retention::Session;
                p.max_retain = Retention::Session;
            }),
            ("retain 1h", |p| p.retain = Retention::For(Duration::from_secs(3600))),
            ("relock − screen-lock", |p| {
                p.relock_on.remove(&RelockEvent::ScreenLock);
            }),
            ("relock + suspend", |p| {
                p.relock_on.insert(RelockEvent::Suspend);
            }),
            ("origins + unknown", |p| p.origins.push(OriginRule::Unknown)),
            ("origins − wsl", |p| p.origins = vec![OriginRule::Local]),
            ("origins swapped", |p| p.origins = vec![OriginRule::Local, OriginRule::Unknown]),
            ("prompt any", |p| p.prompt = PromptMode::Any),
            ("burst on", |p| p.burst = true),
        ];
        for (one_label, one_edit) in &edits {
            for (other_label, other_edit) in &edits {
                let (mut one, mut other) = (confirm_policy(), confirm_policy());
                one_edit(&mut one);
                other_edit(&mut other);
                let merged = stricter_policy(&one, &other);
                for (side, policy) in [("approved", &one), ("wanted", &other)] {
                    let loosened: Vec<String> = policy_changes(policy, &merged)
                        .iter()
                        .filter(|change| change.loosens)
                        .map(ToString::to_string)
                        .collect();
                    assert!(
                        loosened.is_empty(),
                        "(stricter of [{one_label}] and [{other_label}] against {side}): \
                         expected nothing loosened | received: {loosened:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_stricter_policy_takes_each_setting_from_whichever_side_asks_for_more() {
        let approved = KeyPolicy {
            gate: Gate::Passphrase,
            retain: Retention::Never,
            max_retain: Retention::Never,
            relock_on: BTreeSet::from([RelockEvent::ScreenLock]),
            origins: rules(&["local", "wsl"]),
            prompt: PromptMode::GuiOnly,
            burst: false,
            sign_session: std::time::Duration::ZERO,
        };
        let wanted = KeyPolicy {
            gate: Gate::None,
            retain: Retention::Session,
            max_retain: Retention::Session,
            relock_on: BTreeSet::from([RelockEvent::Logout]),
            origins: rules(&["wsl", "unknown"]),
            prompt: PromptMode::Any,
            burst: true,
            sign_session: std::time::Duration::ZERO,
        };
        assert_eq!(
            stricter_policy(&approved, &wanted),
            KeyPolicy {
                gate: Gate::Passphrase,
                retain: Retention::Never,
                max_retain: Retention::Never,
                relock_on: BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Logout]),
                origins: rules(&["wsl"]),
                prompt: PromptMode::GuiOnly,
                burst: false,
                sign_session: std::time::Duration::ZERO
            }
        );
    }

    #[test]
    fn two_gates_of_the_same_strictness_keep_the_approved_one() {
        let master = KeyPolicy { gate: Gate::Master, ..confirm_policy() };
        let passphrase = KeyPolicy { gate: Gate::Passphrase, ..confirm_policy() };
        assert_eq!(stricter_policy(&master, &passphrase).gate, Gate::Master);
        assert_eq!(stricter_policy(&passphrase, &master).gate, Gate::Passphrase);
    }

    #[test]
    fn origins_that_share_no_rule_leave_none_to_allow_a_request() {
        let local = KeyPolicy { origins: rules(&["local"]), ..confirm_policy() };
        let wsl = KeyPolicy { origins: rules(&["wsl"]), ..confirm_policy() };
        assert_eq!(stricter_policy(&local, &wsl).origins, []);
    }

    #[test]
    fn identical_policies_have_no_changes() {
        assert_eq!(policy_changes(&confirm_policy(), &confirm_policy()), []);
    }

    fn text<'a>(retain: &'a str, relock: &'a [String], origins: &'a [String]) -> PolicyText<'a> {
        PolicyText {
            gate: "confirm",
            retain,
            max_retain: "8h",
            relock_on: relock,
            origins,
            gui_only: true,
            burst: false,
            sign_session: "off",
        }
    }

    #[test]
    fn a_policy_text_parses_with_the_configuration_parsers() {
        let relock = vec!["screen-lock".to_owned()];
        let origins = vec!["local".to_owned(), "wsl".to_owned(), "local".to_owned()];
        assert_eq!(text("8h", &relock, &origins).parse("git").unwrap(), confirm_policy());
    }

    #[test]
    fn a_policy_text_names_every_bad_value_where_the_configuration_would() {
        let relock = vec!["lid-close".to_owned()];
        let origins = vec!["remote".to_owned()];
        let errors: Vec<String> = text("8 hours", &relock, &origins)
            .parse("git-signing")
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            errors,
            [
                "(keys.git-signing.retain): expected never | session | a duration such as 15m or 8h | received: \"8 hours\"",
                "(keys.git-signing.relock_on[0]): expected screen-lock | suspend | logout | received: \"lid-close\"",
                "(keys.git-signing.origins[0]): expected local | wsl | container | unknown | forwarded:<host pattern> | forwarded:SHA256:<fingerprint> | received: \"remote\"",
            ]
        );
        let empty: Vec<String> = text("8h", &[], &[])
            .parse("git")
            .unwrap_err()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(empty, ["(keys.git.origins): expected at least one origin | received: []"]);
    }

    #[test]
    fn a_policy_text_follows_the_rules_between_settings() {
        let origins = vec!["local".to_owned()];
        let messages = |text: PolicyText<'_>| -> Vec<String> {
            text.parse("git").unwrap_err().iter().map(ToString::to_string).collect()
        };
        assert_eq!(
            messages(text("session", &[], &origins)),
            ["(keys.git.retain): expected at most max_retain (8h) | received: \"session\""]
        );
        assert_eq!(
            messages(PolicyText { gate: "master", ..text("never", &[], &origins) }),
            [
                "(keys.git.max_retain): expected never with gate = \"master\" (the key is asked for on every use) | received: \"8h\""
            ]
        );
        let strict =
            PolicyText { gate: "passphrase", max_retain: "never", ..text("never", &[], &origins) };
        assert_eq!(strict.parse("git").unwrap().gate, Gate::Passphrase);
    }

    #[test]
    fn every_setting_has_its_configuration_name() {
        let names: Vec<&str> = PolicySetting::ALL.iter().map(|setting| setting.as_str()).collect();
        assert_eq!(
            names,
            [
                "gate",
                "retain",
                "max_retain",
                "relock_on",
                "origins",
                "prompt",
                "burst",
                "sign_session"
            ]
        );
    }
}

#[cfg(test)]
mod sign_session_tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_longer_signing_session_loosens_under_a_gate_that_asks() {
        let with = |gate, hours: u64| KeyPolicy {
            gate,
            sign_session: Duration::from_secs(hours * 3600),
            ..KeyPolicy::vault_default()
        };
        let loosens = |old: KeyPolicy, new: KeyPolicy| {
            policy_changes(&old, &new)
                .into_iter()
                .find(|change| change.setting == PolicySetting::SignSession)
                .map(|change| change.loosens)
        };
        assert_eq!(loosens(with(Gate::Confirm, 0), with(Gate::Confirm, 1)), Some(true));
        assert_eq!(loosens(with(Gate::Confirm, 2), with(Gate::Confirm, 1)), Some(false));
        assert_eq!(loosens(with(Gate::None, 0), with(Gate::Confirm, 1)), Some(false));
        let merged = stricter_policy(&with(Gate::Confirm, 1), &with(Gate::Confirm, 8));
        assert_eq!(merged.sign_session, Duration::from_secs(3600));
        let merged = stricter_policy(&with(Gate::Confirm, 1), &with(Gate::None, 0));
        assert_eq!(merged.sign_session, Duration::from_secs(3600), "(a side that asks nothing)");
    }
}
