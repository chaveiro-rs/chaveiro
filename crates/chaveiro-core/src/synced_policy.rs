// SPDX-License-Identifier: GPL-3.0-or-later

//! The policy of an SSH key item, from its `chaveiro.*` custom fields.
//!
//! Policy that comes from the vault is advice from a less trusted place than the local
//! configuration. Anything unreadable, invalid or contradictory ends up stricter than the
//! default, never looser, and comes with a warning.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::str::FromStr;
use std::time::Duration;

use crate::policy::{
    Gate, KeyPolicy, OriginRule, PolicyOverride, PromptMode, RelockEvent, Retention,
    format_sign_session, parse_sign_session,
};
use crate::policy_change::PolicySetting;

/// Custom field names that carry policy start with this, in any ASCII case and after
/// surrounding blanks; see [`policy_setting`].
const POLICY_FIELD_PREFIX: &str = "chaveiro.";

/// The setting part of a policy field name, or `None` for any other field. The name is
/// trimmed and the prefix matched without ASCII case: `Chaveiro.Gate ` is a misspelled
/// policy field, and reading it as an unrelated field would give the looser default.
pub fn policy_setting(name: &str) -> Option<&str> {
    let name = name.trim();
    let prefix = name.get(..POLICY_FIELD_PREFIX.len())?;
    prefix.eq_ignore_ascii_case(POLICY_FIELD_PREFIX).then(|| name[prefix.len()..].trim())
}

/// The `chaveiro.*` field that holds the item's SSH certificate line instead of a policy
/// setting, as `chaveiro.certificate`. It is read apart from the policy, so it neither
/// counts as an unknown setting nor changes the policy.
const CERTIFICATE_SETTING: &str = "certificate";

/// Whether `setting`, the part of a field name that [`policy_setting`] returns, is the
/// certificate field.
pub fn is_certificate_setting(setting: &str) -> bool {
    setting.eq_ignore_ascii_case(CERTIFICATE_SETTING)
}

/// Longest fixed retention a synced field may set. Longer durations parse (up to
/// `u64::MAX` seconds) but mean nothing a user wants, and one large enough cannot be added
/// to a clock reading; they become this cap. `session` is not a duration and stays allowed.
const MAX_SYNCED_RETENTION: Retention = Retention::For(Duration::from_secs(30 * 24 * 3600));

/// The settings a field can name, in the order the warning about an unknown one lists them.
const SETTINGS: [PolicySetting; 8] = [
    PolicySetting::Gate,
    PolicySetting::Retain,
    PolicySetting::MaxRetain,
    PolicySetting::Origins,
    PolicySetting::RelockOn,
    PolicySetting::Prompt,
    PolicySetting::Burst,
    PolicySetting::SignSession,
];

/// What each setting falls back to when its field cannot be trusted: the strictest value
/// its type has.
fn strict_policy() -> KeyPolicy {
    KeyPolicy {
        gate: Gate::Master,
        retain: Retention::Never,
        max_retain: Retention::Never,
        relock_on: BTreeSet::from([
            RelockEvent::ScreenLock,
            RelockEvent::Suspend,
            RelockEvent::Logout,
        ]),
        origins: vec![OriginRule::Local],
        prompt: PromptMode::GuiOnly,
        burst: false,
        sign_session: Duration::ZERO,
    }
}

/// Builds the policy of an SSH key item from its `chaveiro.*` fields, given as (name,
/// value) pairs in item order. `damaged` says that a custom field of the item did not
/// decrypt; such a field cannot be told apart from a damaged `chaveiro.*` field, so every
/// setting then takes its strict value. A field under the prefix that names no known
/// setting is treated the same way.
///
/// Field names are trimmed, and the prefix and the setting compare without ASCII case.
///
/// Starts from [`KeyPolicy::vault_default`] and applies each setting:
///
/// - a value that does not parse makes the setting take its strict value (`gate=master`,
///   `retain` and `max_retain` `never`, `relock_on` every event, `origins=local`,
///   `prompt=gui-only`, `burst=false`), even when another field of the same name parses;
/// - several valid fields of the same name combine to the stricter: the stricter gate,
///   the shorter retention, `gui-only`, no burst, the origins every field allows, and the
///   relock events of all fields.
///
/// Each of these cases adds a warning that says what applies. A synced field may loosen
/// the default (that is what it is for); local configuration can only tighten the result,
/// through [`KeyPolicy::tightened_by`].
///
/// Trust: in a field-level item each field is encrypted and authenticated on its own, but
/// the list of fields is not, so the server can delete a `chaveiro.*` field and the
/// setting silently returns to the default. Synced policy is only as trustworthy as the
/// server; the local configuration layer is the authority.
///
/// Fields: `gate`, `retain`, `max_retain`, `origins` and `relock_on` (comma-separated),
/// `prompt`, `burst` (`true` or `false`), `sign_session` (`off` or a duration).
pub fn policy_from_fields(fields: &[(String, String)], damaged: bool) -> (KeyPolicy, Vec<String>) {
    let mut warnings = Vec::new();
    if damaged {
        warnings.push(
            "(chaveiro.* fields): expected custom fields that decrypt | received: a field whose \
             name or value does not; every setting takes its strict value"
                .to_owned(),
        );
        return (strict_policy(), warnings);
    }

    // The values of each known setting, in item order. Keyed by name, which puts the warnings
    // in the alphabetical order of the settings.
    let mut values: BTreeMap<&str, (PolicySetting, Vec<&str>)> = BTreeMap::new();
    let mut unknown_setting = false;
    for (name, value) in fields {
        let Some(setting) = policy_setting(name) else {
            continue;
        };
        if is_certificate_setting(setting) {
            continue;
        }
        let known = SETTINGS.into_iter().find(|known| known.as_str().eq_ignore_ascii_case(setting));
        if let Some(known) = known {
            let (_, of_setting) =
                values.entry(known.as_str()).or_insert_with(|| (known, Vec::new()));
            of_setting.push(value.trim());
        } else {
            // A misspelled setting may have meant to tighten one; like a damaged field,
            // it cannot be told which.
            unknown_setting = true;
            warnings.push(format!(
                "({name:?}): expected one of {} | received: {setting:?}; every setting takes \
                 its strict value",
                SETTINGS.map(PolicySetting::as_str).join(", ")
            ));
        }
    }
    if unknown_setting {
        return (strict_policy(), warnings);
    }

    let mut policy = KeyPolicy::vault_default();
    let strict = strict_policy();
    for (name, (setting, values)) in &values {
        let mut resolve = Resolver { setting: name, values, warnings: &mut warnings };
        match setting {
            PolicySetting::Gate => {
                policy.gate = resolve.apply(Gate::from_str, strict.gate, |first, second| {
                    if second.strictness() >= first.strictness() { second } else { first }
                });
            }
            PolicySetting::Retain => {
                policy.retain = resolve.apply(Retention::from_str, strict.retain, Ord::min)
            }
            PolicySetting::MaxRetain => {
                policy.max_retain = resolve.apply(Retention::from_str, strict.max_retain, Ord::min);
            }
            PolicySetting::Origins => {
                policy.origins = resolve
                    .apply(parse_origins, OriginList(strict.origins.clone()), OriginList::intersect)
                    .0;
            }
            PolicySetting::RelockOn => {
                policy.relock_on = resolve
                    .apply(parse_relock, EventSet(strict.relock_on.clone()), EventSet::union)
                    .0;
            }
            PolicySetting::Prompt => {
                policy.prompt =
                    resolve.apply(PromptMode::from_str, strict.prompt, |first, second| {
                        if first == PromptMode::GuiOnly { first } else { second }
                    });
            }
            PolicySetting::Burst => {
                policy.burst =
                    resolve.apply(parse_bool, strict.burst, |first, second| first && second)
            }
            PolicySetting::SignSession => {
                policy.sign_session =
                    resolve.apply(parse_session, Session(strict.sign_session), Ord::min).0;
            }
        }
    }

    for (setting, retention) in
        [("retain", &mut policy.retain), ("max_retain", &mut policy.max_retain)]
    {
        if *retention > MAX_SYNCED_RETENTION && *retention != Retention::Session {
            warnings.push(format!(
                "({POLICY_FIELD_PREFIX}{setting}): expected at most {MAX_SYNCED_RETENTION} or session | received: {retention}; using {MAX_SYNCED_RETENTION}"
            ));
            *retention = MAX_SYNCED_RETENTION;
        }
    }
    if policy.retain > policy.max_retain {
        warnings.push(format!(
            "(chaveiro.retain): expected at most chaveiro.max_retain ({}) | received: {}; using {}",
            policy.max_retain, policy.retain, policy.max_retain
        ));
        policy.retain = policy.max_retain;
    }
    // A gate that asks for the secret on every use keeps nothing in memory, as in the
    // local configuration.
    if policy.gate.retypes_secret() {
        policy.retain = Retention::Never;
        policy.max_retain = Retention::Never;
        policy.sign_session = Duration::ZERO;
    }
    (policy, warnings)
}

/// The policy a personal SSH key item whose custom fields are `fields`, as (name, value)
/// pairs in item order, carries once synced, and the warnings the sync reports about them.
/// For a client that writes `chaveiro.*` fields, to check them exactly as they will be
/// read: no warning means every field says what it was meant to.
#[must_use]
pub fn ssh_key_policy(fields: &[(String, String)]) -> (KeyPolicy, Vec<String>) {
    policy_from_fields(fields, false)
}

/// `synced` limited to what [`KeyPolicy::vault_default`] allows: per setting, the stricter
/// of the two. For items owned by an organization, whose fields anyone who holds the
/// organization key can write, including a server that added the user to an organization
/// it controls.
pub fn no_looser_than_default(synced: &KeyPolicy) -> KeyPolicy {
    KeyPolicy::vault_default().tightened_by(&PolicyOverride {
        gate: Some(synced.gate),
        retain: Some(synced.retain),
        max_retain: Some(synced.max_retain),
        relock_on: Some(synced.relock_on.clone()),
        origins: Some(synced.origins.clone()),
        prompt: Some(synced.prompt),
        burst: Some(synced.burst),
        sign_session: Some(synced.sign_session),
    })
}

/// Resolves the values of one setting to the value that applies, and warns about invalid
/// and duplicated fields.
struct Resolver<'a> {
    setting: &'a str,
    values: &'a [&'a str],
    warnings: &'a mut Vec<String>,
}

impl Resolver<'_> {
    /// Parses every value with `parse`. Any invalid value gives `strict`; several valid
    /// ones combine with `stricter`.
    fn apply<T: Clone + Display>(
        &mut self,
        parse: impl Fn(&str) -> Result<T, String>,
        strict: T,
        stricter: impl Fn(T, T) -> T,
    ) -> T {
        let name = format!("{POLICY_FIELD_PREFIX}{}", self.setting);
        let mut invalid = false;
        let mut combined: Option<T> = None;
        for value in self.values {
            match parse(value) {
                Ok(parsed) => {
                    combined = Some(match combined {
                        Some(earlier) => stricter(earlier, parsed),
                        None => parsed,
                    });
                }
                Err(error) => {
                    invalid = true;
                    self.warnings
                        .push(format!("({name}): {error}; the strict value {strict} applies"));
                }
            }
        }
        let applies = match combined {
            Some(value) if !invalid => value,
            _ => strict,
        };
        if self.values.len() > 1 {
            let reason = if invalid { "one of them is invalid" } else { "the stricter" };
            self.warnings.push(format!(
                "({name}): expected one field of this name | received: {}; {applies} applies ({reason})",
                self.values.len()
            ));
        }
        applies
    }
}

/// Origins, displayed as in a field.
#[derive(Clone)]
struct OriginList(Vec<OriginRule>);

impl OriginList {
    /// The rules both lists have: a request must be allowed by every field.
    fn intersect(self, other: Self) -> Self {
        Self(self.0.into_iter().filter(|rule| other.0.contains(rule)).collect())
    }
}

impl Display for OriginList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_list(f, self.0.iter())
    }
}

/// Writes `items` comma-separated, or `none`.
fn write_list<T: Display>(
    f: &mut std::fmt::Formatter<'_>,
    items: impl Iterator<Item = T>,
) -> std::fmt::Result {
    let items: Vec<String> = items.map(|item| item.to_string()).collect();
    if items.is_empty() { f.write_str("none") } else { f.write_str(&items.join(",")) }
}

/// Relock events, displayed as in a field.
#[derive(Clone)]
struct EventSet(BTreeSet<RelockEvent>);

impl EventSet {
    /// The events of both sets: the key relocks on any event any field names.
    fn union(mut self, other: Self) -> Self {
        self.0.extend(other.0);
        self
    }
}

impl Display for EventSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write_list(f, self.0.iter())
    }
}

fn parse_origins(value: &str) -> Result<OriginList, String> {
    let origins = parse_list::<OriginRule>(value)?;
    if origins.is_empty() {
        return Err("expected at least one origin | received: none".to_owned());
    }
    Ok(OriginList(origins))
}

fn parse_relock(value: &str) -> Result<EventSet, String> {
    Ok(EventSet(parse_list::<RelockEvent>(value)?.into_iter().collect()))
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("expected true | false | received: {value:?}")),
    }
}

/// A `sign_session` value, displayed as in a field.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Session(Duration);

impl Display for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format_sign_session(self.0))
    }
}

fn parse_session(value: &str) -> Result<Session, String> {
    parse_sign_session(value).map(Session)
}

/// Parses a comma-separated list; blanks between commas are skipped.
fn parse_list<T: FromStr<Err = String>>(value: &str) -> Result<Vec<T>, String> {
    value.split(',').map(str::trim).filter(|item| !item.is_empty()).map(T::from_str).collect()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs.iter().map(|(name, value)| ((*name).to_owned(), (*value).to_owned())).collect()
    }

    #[test]
    fn every_policy_setting_can_be_named_by_a_field() {
        let missing: Vec<PolicySetting> =
            PolicySetting::ALL.into_iter().filter(|setting| !SETTINGS.contains(setting)).collect();
        assert!(missing.is_empty(), "(synced settings): expected every one | missing {missing:?}");
    }

    #[test]
    fn no_fields_give_the_vault_default() {
        let (policy, warnings) = policy_from_fields(&fields(&[("notes", "x")]), false);
        assert_eq!(policy, KeyPolicy::vault_default());
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn every_field_applies() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[
                ("chaveiro.gate", "none"),
                ("chaveiro.retain", "8h"),
                ("chaveiro.max_retain", "1d"),
                ("chaveiro.origins", "local, wsl,forwarded:*.example.com"),
                ("chaveiro.relock_on", "screen-lock,suspend"),
                ("chaveiro.prompt", "gui-only"),
                ("chaveiro.burst", "False"),
            ]),
            false,
        );
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(policy.gate, Gate::None);
        assert_eq!(policy.retain, Retention::For(Duration::from_secs(8 * 3600)));
        assert_eq!(policy.max_retain, Retention::For(Duration::from_secs(24 * 3600)));
        assert_eq!(
            policy.origins,
            [OriginRule::Local, OriginRule::Wsl, OriginRule::ForwardedHost("*.example.com".into())]
        );
        assert_eq!(
            policy.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
        assert_eq!(policy.prompt, PromptMode::GuiOnly);
        assert!(!policy.burst);
    }

    /// Regression: a value that did not parse kept the default, which is looser than the
    /// value the field may have meant (`gate=mastr` left a one-click gate).
    #[test]
    fn invalid_values_take_the_strict_value_and_warn() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[
                ("chaveiro.gate", "strict"),
                ("chaveiro.retain", "forever"),
                ("chaveiro.max_retain", "a while"),
                ("chaveiro.origins", "local,remote"),
                ("chaveiro.relock_on", "lid-close"),
                ("chaveiro.prompt", "tty"),
                ("chaveiro.burst", "maybe"),
            ]),
            false,
        );
        assert_eq!(policy, strict_policy());
        assert_eq!(
            warnings,
            [
                "(chaveiro.burst): expected true | false | received: \"maybe\"; the strict value false applies",
                "(chaveiro.gate): expected none | confirm | passphrase | master | received: \"strict\"; the strict value master applies",
                "(chaveiro.max_retain): expected never | session | a duration such as 15m or 8h | received: \"a while\"; the strict value never applies",
                "(chaveiro.origins): expected local | wsl | container | unknown | forwarded:<host pattern> | forwarded:SHA256:<fingerprint> | received: \"remote\"; the strict value local applies",
                "(chaveiro.prompt): expected any | gui-only | received: \"tty\"; the strict value gui-only applies",
                "(chaveiro.relock_on): expected screen-lock | suspend | logout | received: \"lid-close\"; the strict value screen-lock,suspend,logout applies",
                "(chaveiro.retain): expected never | session | a duration such as 15m or 8h | received: \"forever\"; the strict value never applies",
            ]
        );
    }

    /// Regression: `chaveiro.gate ` and `Chaveiro.gate` were not policy fields, and
    /// `chaveiro.Gate` or `chaveiro.colour` were ignored, so a misspelled field gave the
    /// looser default.
    #[test]
    fn misspelled_field_names_read_as_the_setting_or_make_everything_strict() {
        for name in [" chaveiro.gate ", "Chaveiro.gate", "chaveiro.Gate", "CHAVEIRO.GATE"] {
            let (policy, warnings) = policy_from_fields(&fields(&[(name, "confirm")]), false);
            assert_eq!(policy.gate, Gate::Confirm, "field {name:?}");
            assert!(warnings.is_empty(), "field {name:?}: {warnings:?}");
        }
        for name in ["chaveiro.colour", "Chaveiro.gat", "chaveiro.gate.x", "chaveiro."] {
            let (policy, warnings) =
                policy_from_fields(&fields(&[(name, "none"), ("chaveiro.gate", "none")]), false);
            assert_eq!(policy, strict_policy(), "field {name:?}");
            let setting = policy_setting(name).unwrap();
            assert_eq!(
                warnings,
                [format!(
                    "({name:?}): expected one of gate, retain, max_retain, origins, relock_on, \
                     prompt, burst, sign_session | received: {setting:?}; every setting takes its strict value"
                )]
            );
        }
    }

    /// The certificate field sits among the `chaveiro.*` fields and is not a setting: it
    /// must not turn the policy strict as a misspelled setting does.
    #[test]
    fn the_certificate_field_is_not_a_policy_setting_and_does_not_tighten_the_policy() {
        for name in ["chaveiro.certificate", " Chaveiro.Certificate ", "CHAVEIRO.CERTIFICATE"] {
            let (policy, warnings) = policy_from_fields(
                &fields(&[
                    (name, "ssh-ed25519-cert-v01@openssh.com AAAA"),
                    ("chaveiro.gate", "none"),
                ]),
                false,
            );
            assert_eq!(policy.gate, Gate::None, "field {name:?}");
            assert!(warnings.is_empty(), "field {name:?}: {warnings:?}");
            assert!(is_certificate_setting(policy_setting(name).unwrap()), "field {name:?}");
        }
        assert!(!is_certificate_setting("certificates"), "(a longer name)");
        assert!(!is_certificate_setting("gate"), "(another setting)");
    }

    #[test]
    fn policy_setting_trims_and_ignores_the_prefix_case() {
        assert_eq!(policy_setting(" Chaveiro.retain\t"), Some("retain"));
        assert_eq!(policy_setting("CHAVEIRO. gate"), Some("gate"));
        assert_eq!(policy_setting("chaveiro."), Some(""));
        for name in ["notes", "chaveiro", "xchaveiro.gate", "", "çhaveiro.gate"] {
            assert_eq!(policy_setting(name), None, "expected no policy field | received: {name:?}");
        }
    }

    #[test]
    fn an_empty_origin_list_takes_the_strict_value() {
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.origins", " , ")]), false);
        assert_eq!(policy.origins, [OriginRule::Local]);
        assert_eq!(
            warnings,
            [
                "(chaveiro.origins): expected at least one origin | received: none; the strict value local applies"
            ]
        );
    }

    /// Regression: with a duplicated field, a later invalid value kept the earlier, looser
    /// one, and the warning said the last one applied.
    #[test]
    fn an_invalid_duplicate_wins_with_the_strict_value() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[("chaveiro.gate", "none"), ("chaveiro.gate", "mastr")]),
            false,
        );
        assert_eq!(policy.gate, Gate::Master);
        assert_eq!(
            warnings,
            [
                "(chaveiro.gate): expected none | confirm | passphrase | master | received: \"mastr\"; the strict value master applies",
                "(chaveiro.gate): expected one field of this name | received: 2; master applies (one of them is invalid)",
            ]
        );
    }

    #[test]
    fn valid_duplicates_combine_to_the_stricter_value() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[
                ("chaveiro.gate", "confirm"),
                ("chaveiro.gate", "none"),
                ("chaveiro.retain", "1h"),
                ("chaveiro.retain", "8h"),
                ("chaveiro.prompt", "gui-only"),
                ("chaveiro.prompt", "any"),
                ("chaveiro.burst", "false"),
                ("chaveiro.burst", "true"),
                ("chaveiro.origins", "local,wsl"),
                ("chaveiro.origins", "wsl,unknown"),
                ("chaveiro.relock_on", "suspend"),
                ("chaveiro.relock_on", "logout"),
            ]),
            false,
        );
        assert_eq!(policy.gate, Gate::Confirm);
        assert_eq!(policy.retain, Retention::For(Duration::from_secs(3600)));
        assert_eq!(policy.prompt, PromptMode::GuiOnly);
        assert!(!policy.burst);
        assert_eq!(policy.origins, [OriginRule::Wsl]);
        assert_eq!(policy.relock_on, BTreeSet::from([RelockEvent::Suspend, RelockEvent::Logout]));
        assert_eq!(
            warnings,
            [
                "(chaveiro.burst): expected one field of this name | received: 2; false applies (the stricter)",
                "(chaveiro.gate): expected one field of this name | received: 2; confirm applies (the stricter)",
                "(chaveiro.origins): expected one field of this name | received: 2; wsl applies (the stricter)",
                "(chaveiro.prompt): expected one field of this name | received: 2; gui-only applies (the stricter)",
                "(chaveiro.relock_on): expected one field of this name | received: 2; suspend,logout applies (the stricter)",
                "(chaveiro.retain): expected one field of this name | received: 2; 1h applies (the stricter)",
            ]
        );
    }

    /// Regression: a custom field that did not decrypt was skipped, so a server could
    /// corrupt a `chaveiro.*` field and get the looser default.
    #[test]
    fn a_damaged_field_makes_every_setting_strict() {
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.gate", "none")]), true);
        assert_eq!(policy, strict_policy());
        assert_eq!(
            warnings,
            [
                "(chaveiro.* fields): expected custom fields that decrypt | received: a field whose name or value does not; every setting takes its strict value"
            ]
        );
    }

    #[test]
    fn retention_is_clamped_and_retyping_gates_keep_nothing() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[("chaveiro.retain", "session"), ("chaveiro.max_retain", "1h")]),
            false,
        );
        assert_eq!(policy.retain, Retention::For(Duration::from_secs(3600)));
        assert_eq!(
            warnings,
            [
                "(chaveiro.retain): expected at most chaveiro.max_retain (1h) | received: session; using 1h"
            ]
        );

        let (policy, _) = policy_from_fields(
            &fields(&[("chaveiro.gate", "master"), ("chaveiro.retain", "8h")]),
            false,
        );
        assert_eq!(policy.gate, Gate::Master);
        assert_eq!((policy.retain, policy.max_retain), (Retention::Never, Retention::Never));
    }

    /// Regression: `retain=18446744073709551615s` parsed, and an agent that added it to a
    /// clock reading panicked.
    #[test]
    fn synced_retention_is_capped_at_thirty_days() {
        let (policy, warnings) = policy_from_fields(
            &fields(&[
                ("chaveiro.retain", "18446744073709551615s"),
                ("chaveiro.max_retain", "31d"),
            ]),
            false,
        );
        let cap = Retention::For(Duration::from_secs(30 * 24 * 3600));
        assert_eq!((policy.retain, policy.max_retain), (cap, cap));
        assert_eq!(
            warnings,
            [
                format!(
                    "(chaveiro.retain): expected at most 30d or session | received: {}; using 30d",
                    Retention::For(Duration::from_secs(u64::MAX))
                ),
                "(chaveiro.max_retain): expected at most 30d or session | received: 31d; using 30d"
                    .to_owned(),
            ]
        );
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.retain", "30d")]), false);
        assert_eq!((policy.retain, warnings.len()), (cap, 0));
        assert_eq!(
            KeyPolicy::vault_default().max_retain,
            Retention::Session,
            "session stays allowed"
        );
    }

    #[test]
    fn organization_policy_keeps_the_stricter_of_default_and_synced() {
        let (loose, _) = policy_from_fields(
            &fields(&[
                ("chaveiro.gate", "none"),
                ("chaveiro.origins", "local,wsl,forwarded:*"),
                ("chaveiro.prompt", "gui-only"),
                ("chaveiro.retain", "1h"),
                ("chaveiro.relock_on", "suspend"),
            ]),
            false,
        );
        let limited = no_looser_than_default(&loose);
        let default = KeyPolicy::vault_default();
        assert_eq!(limited.gate, default.gate, "a looser gate is ignored");
        assert_eq!(limited.origins, default.origins, "extra origins are ignored");
        assert!(limited.burst);
        assert_eq!(limited.prompt, PromptMode::GuiOnly, "a stricter prompt applies");
        assert_eq!(limited.retain, Retention::For(Duration::from_secs(3600)));
        // #208: the default events stay; an organization item cannot turn them off.
        assert_eq!(limited.relock_on, RelockEvent::defaults(), "fewer relock events are ignored");
        let (open, _) = policy_from_fields(&fields(&[("chaveiro.relock_on", "")]), false);
        assert_eq!(no_looser_than_default(&open).relock_on, RelockEvent::defaults());
        assert_eq!(no_looser_than_default(&default), default);
    }

    /// #208: an item that names no relock events locks with the system.
    #[test]
    fn an_item_without_relock_on_locks_on_the_default_events() {
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.gate", "none")]), false);
        assert_eq!(
            (policy.relock_on, warnings.len()),
            (RelockEvent::defaults(), 0),
            "(no chaveiro.relock_on): expected the default events and no warning"
        );
    }

    #[test]
    fn written_fields_are_checked_as_a_sync_reads_them() {
        let (policy, warnings) = ssh_key_policy(&fields(&[("chaveiro.gate", "none")]));
        assert_eq!((policy.gate, warnings.len()), (Gate::None, 0));
        let (policy, warnings) = ssh_key_policy(&fields(&[("chaveiro.gate", "mastr")]));
        assert_eq!(policy.gate, Gate::Master, "(invalid gate): expected the strict value");
        assert_eq!(warnings.len(), 1, "(invalid gate): expected a warning | {warnings:?}");
    }

    #[test]
    fn an_empty_relock_list_means_none() {
        let (policy, warnings) = policy_from_fields(&fields(&[("chaveiro.relock_on", "")]), false);
        assert!(policy.relock_on.is_empty() && warnings.is_empty());
    }
}

#[cfg(test)]
mod sign_session_tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn a_synced_signing_session_is_read_and_a_bad_one_is_off() {
        let read = |values: &[&str]| {
            let fields: Vec<(String, String)> = values
                .iter()
                .map(|value| ("chaveiro.sign_session".to_owned(), (*value).to_owned()))
                .collect();
            let (policy, warnings) = policy_from_fields(&fields, false);
            (policy.sign_session.as_secs(), warnings.len())
        };
        assert_eq!(read(&["1h"]), (3600, 0));
        assert_eq!(read(&["2h", "1h"]), (3600, 1), "(two fields): expected the shorter");
        assert_eq!(read(&["12h"]), (0, 1), "(above the bound): expected off and a warning");
        let (organization, _) =
            policy_from_fields(&[("chaveiro.sign_session".to_owned(), "1h".to_owned())], false);
        assert_eq!(no_looser_than_default(&organization).sign_session, Duration::ZERO);
    }
}
