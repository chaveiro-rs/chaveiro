// SPDX-License-Identifier: GPL-3.0-or-later

//! The per-key policy: what every use requires, how long a key stays unlocked, and where
//! requests may come from.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use crate::duration::{format_duration, parse_duration};

/// What every use of a secret requires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gate {
    /// Nothing, once the secret is unlocked.
    None,
    /// One click.
    Confirm,
    /// The passphrase of the key file, typed again.
    Passphrase,
    /// The master password of the vault, typed again.
    Master,
}

impl Gate {
    /// The gates a security key takes, in the order an editor offers them. The key has no
    /// passphrase and no master password to type, so the device's own touch or PIN is the
    /// only secret and the gate chooses whether a click comes first.
    pub const SECURITY_KEY: [Self; 2] = [Self::None, Self::Confirm];

    /// Orders gates by how much they ask of the user. `Passphrase` and `Master` are equally
    /// strict; they differ in which secret is typed.
    #[must_use]
    pub const fn strictness(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Confirm => 1,
            Self::Passphrase | Self::Master => 2,
        }
    }

    /// True when every use needs the secret typed again.
    #[must_use]
    pub const fn retypes_secret(self) -> bool {
        matches!(self, Self::Passphrase | Self::Master)
    }

    /// The name used in configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Confirm => "confirm",
            Self::Passphrase => "passphrase",
            Self::Master => "master",
        }
    }
}

impl FromStr for Gate {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "none" => Ok(Self::None),
            "confirm" => Ok(Self::Confirm),
            "passphrase" => Ok(Self::Passphrase),
            "master" => Ok(Self::Master),
            _ => Err(format!("expected none | confirm | passphrase | master | received: {text:?}")),
        }
    }
}

impl fmt::Display for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How long a decrypted secret stays in memory after it is unlocked.
///
/// The order is by length: `Never < For(short) < For(long) < Session`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Retention {
    /// Only while the operation runs.
    Never,
    /// For a fixed time after the unlock.
    For(Duration),
    /// Until the daemon exits, which happens at logout or reboot.
    Session,
}

impl FromStr for Retention {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "never" => Ok(Self::Never),
            "session" | "logout" => Ok(Self::Session),
            _ => match parse_duration(text) {
                Ok(Duration::ZERO) => Ok(Self::Never),
                Ok(duration) => Ok(Self::For(duration)),
                Err(_) => Err(format!(
                    "expected never | session | a duration such as 15m or 8h | received: {text:?}"
                )),
            },
        }
    }
}

impl fmt::Display for Retention {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Never => f.write_str("never"),
            Self::For(duration) => f.write_str(&format_duration(*duration)),
            Self::Session => f.write_str("session"),
        }
    }
}

impl Retention {
    /// The retentions a dialog offers when the ceiling is `max` and the configured default
    /// is `default`: a fixed ladder cut at `max`, plus `max` and `default` themselves.
    #[must_use]
    pub fn choices(max: Self, default: Self) -> Vec<Self> {
        const LADDER_SECONDS: [u64; 5] = [15 * 60, 3600, 4 * 3600, 8 * 3600, 24 * 3600];
        let mut choices: BTreeSet<Self> = BTreeSet::from([Self::Never, max, default.min(max)]);
        choices.extend(
            LADDER_SECONDS
                .iter()
                .map(|seconds| Self::For(Duration::from_secs(*seconds)))
                .filter(|step| *step <= max),
        );
        choices.into_iter().collect()
    }
}

/// A session event that locks a secret again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RelockEvent {
    /// The screen was locked.
    ScreenLock,
    /// The machine is going to sleep.
    Suspend,
    /// The user is logging out.
    Logout,
}

impl RelockEvent {
    /// The events a vault, a key file entry and a vault key item lock on when they name
    /// none: every event this platform reports, so that walking away from the computer
    /// leaves nothing open. macOS reports no logout (a logout there is a screen lock).
    #[must_use]
    pub fn defaults() -> BTreeSet<Self> {
        let mut events = BTreeSet::from([Self::ScreenLock, Self::Suspend]);
        if cfg!(not(target_os = "macos")) {
            events.insert(Self::Logout);
        }
        events
    }
}

impl FromStr for RelockEvent {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "screen-lock" => Ok(Self::ScreenLock),
            "suspend" => Ok(Self::Suspend),
            "logout" => Ok(Self::Logout),
            _ => Err(format!("expected screen-lock | suspend | logout | received: {text:?}")),
        }
    }
}

impl fmt::Display for RelockEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ScreenLock => "screen-lock",
            Self::Suspend => "suspend",
            Self::Logout => "logout",
        })
    }
}

/// Which prompters may approve a use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum PromptMode {
    /// The graphical prompter, or the terminal when there is no graphical session.
    #[default]
    Any,
    /// The graphical prompter only. With no graphical session the request is denied.
    GuiOnly,
}

impl FromStr for PromptMode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "any" => Ok(Self::Any),
            "gui-only" => Ok(Self::GuiOnly),
            _ => Err(format!("expected any | gui-only | received: {text:?}")),
        }
    }
}

impl fmt::Display for PromptMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Any => "any",
            Self::GuiOnly => "gui-only",
        })
    }
}

/// Where a request came from, as classified by the transport and the session binds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Origin {
    /// A process on this machine.
    Local,
    /// A process inside WSL, through the relay.
    Wsl,
    /// A process on this machine in another user, PID or mount namespace than the agent:
    /// in a container the socket was shared with. Also a process whose namespaces could not
    /// be read, which cannot be shown to be on the host.
    Container,
    /// A remote host, through agent forwarding.
    Forwarded {
        /// `SHA256:...` fingerprint of the key of the host the request came through.
        host_key_fingerprint: String,
        /// Names that key resolves to in `known_hosts`. Empty when it resolves to none.
        host_names: Vec<String>,
    },
    /// The client sent nothing that tells local from forwarded.
    Unknown,
}

impl Origin {
    /// Short label for logs and the audit trail: `local`, `wsl`, `container`, `unknown`, or
    /// `forwarded:<first name or fingerprint>`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Wsl => "wsl".to_owned(),
            Self::Container => "container".to_owned(),
            Self::Unknown => "unknown".to_owned(),
            Self::Forwarded { host_key_fingerprint, host_names } => {
                format!("forwarded:{}", host_names.first().unwrap_or(host_key_fingerprint))
            }
        }
    }
}

/// One entry of a key's `origins` list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OriginRule {
    /// `local`.
    Local,
    /// `wsl`.
    Wsl,
    /// `container`: a process in another namespace than the agent, such as one in a
    /// container that was handed the socket.
    Container,
    /// `unknown`: clients that send no session bind.
    Unknown,
    /// `forwarded:<host pattern>`, with `*` and `?` wildcards. A host on a port other
    /// than 22 is written as `known_hosts` writes it: `forwarded:[host]:2222`.
    ForwardedHost(String),
    /// `forwarded:SHA256:<fingerprint>`.
    ForwardedFingerprint(String),
}

impl OriginRule {
    /// True when a request from `origin` is allowed by this rule.
    #[must_use]
    pub fn allows(&self, origin: &Origin) -> bool {
        match (self, origin) {
            (Self::Local, Origin::Local)
            | (Self::Wsl, Origin::Wsl)
            | (Self::Container, Origin::Container)
            | (Self::Unknown, Origin::Unknown) => true,
            (
                Self::ForwardedFingerprint(expected),
                Origin::Forwarded { host_key_fingerprint, .. },
            ) => expected == host_key_fingerprint,
            // A key that resolves to no name matches no pattern, not even `*`: an
            // unidentified host is never covered by a rule about names.
            (Self::ForwardedHost(pattern), Origin::Forwarded { host_names, .. }) => {
                host_names.iter().any(|name| host_pattern_matches(pattern, name))
            }
            _ => false,
        }
    }

    /// The host name of an exact (wildcard-free) `forwarded:<host>` rule. These names are
    /// candidates for matching hashed `known_hosts` entries.
    #[must_use]
    pub fn exact_host(&self) -> Option<&str> {
        match self {
            Self::ForwardedHost(pattern) if !pattern.contains(['*', '?']) => Some(pattern),
            _ => None,
        }
    }
}

impl FromStr for OriginRule {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            format!(
                "expected local | wsl | container | unknown | forwarded:<host pattern> | forwarded:SHA256:<fingerprint> | received: {text:?}"
            )
        };
        match text {
            "local" => Ok(Self::Local),
            "wsl" => Ok(Self::Wsl),
            "container" => Ok(Self::Container),
            "unknown" => Ok(Self::Unknown),
            _ => {
                let target = text.strip_prefix("forwarded:").ok_or_else(invalid)?;
                if target.is_empty() || target.chars().any(char::is_whitespace) {
                    Err(invalid())
                } else if target.starts_with("SHA256:") {
                    Ok(Self::ForwardedFingerprint(target.to_owned()))
                } else {
                    // Host names compare case-insensitively.
                    Ok(Self::ForwardedHost(target.to_ascii_lowercase()))
                }
            }
        }
    }
}

impl fmt::Display for OriginRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => f.write_str("local"),
            Self::Wsl => f.write_str("wsl"),
            Self::Container => f.write_str("container"),
            Self::Unknown => f.write_str("unknown"),
            Self::ForwardedHost(target) | Self::ForwardedFingerprint(target) => {
                write!(f, "forwarded:{target}")
            }
        }
    }
}

/// Matches `name` against an OpenSSH-style pattern: `*` is any run of characters, `?` is
/// exactly one. The comparison ignores ASCII case.
#[must_use]
pub fn host_pattern_matches(pattern: &str, name: &str) -> bool {
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut pattern_index, mut name_index) = (0, 0);
    // Where to resume after the last `*`: the pattern index after it, and the name index
    // the star currently stops at. Backtracking to one star only keeps this linear-ish.
    let mut resume: Option<(usize, usize)> = None;
    while let Some(actual) = name.get(name_index) {
        match pattern.get(pattern_index) {
            Some(b'*') => {
                resume = Some((pattern_index + 1, name_index));
                pattern_index += 1;
            }
            Some(expected) if *expected == b'?' || expected.eq_ignore_ascii_case(actual) => {
                pattern_index += 1;
                name_index += 1;
            }
            _ => match resume {
                Some((after_star, stopped_at)) => {
                    pattern_index = after_star;
                    name_index = stopped_at + 1;
                    resume = Some((after_star, stopped_at + 1));
                }
                None => return false,
            },
        }
    }
    pattern.get(pattern_index..).unwrap_or_default().iter().all(|byte| *byte == b'*')
}

/// The longest `sign_session` a key can set: a working day, so that an approval never
/// carries over to the next one.
pub const MAX_SIGN_SESSION: Duration = Duration::from_secs(8 * 3600);

/// Parses a `sign_session` value: `off` (or a zero duration) or a duration up to
/// [`MAX_SIGN_SESSION`].
///
/// # Errors
///
/// A value that is not one of those, naming it.
pub fn parse_sign_session(text: &str) -> Result<Duration, String> {
    if text == "off" {
        return Ok(Duration::ZERO);
    }
    match parse_duration(text) {
        Ok(duration) if duration <= MAX_SIGN_SESSION => Ok(duration),
        _ => Err(format!(
            "expected off | a duration up to {} | received: {text:?}",
            format_duration(MAX_SIGN_SESSION)
        )),
    }
}

/// Writes a `sign_session` value as [`parse_sign_session`] reads it.
#[must_use]
pub fn format_sign_session(duration: Duration) -> String {
    if duration.is_zero() { "off".to_owned() } else { format_duration(duration) }
}

/// The complete policy of one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPolicy {
    /// What every signature requires.
    pub gate: Gate,
    /// Retention selected when the unlock dialog opens.
    pub retain: Retention,
    /// Longest retention the dialog may offer.
    pub max_retain: Retention,
    /// Session events that lock the key again.
    pub relock_on: BTreeSet<RelockEvent>,
    /// Where requests may come from. A request from anywhere else is denied before any
    /// prompt.
    pub origins: Vec<OriginRule>,
    /// Which prompters may approve.
    pub prompt: PromptMode,
    /// Whether the dialog offers "allow this process for a short time".
    pub burst: bool,
    /// How long the dialog of a file signature may offer to let the same terminal sign for
    /// without asking. Zero offers no signing session.
    pub sign_session: Duration,
}

impl KeyPolicy {
    /// The policy of a vault SSH key that carries no `chaveiro.*` fields and has no local
    /// entry: one click per use, local requests only, locked again with the system
    /// ([`RelockEvent::defaults`]).
    #[must_use]
    pub fn vault_default() -> Self {
        Self {
            gate: Gate::Confirm,
            retain: Retention::Session,
            max_retain: Retention::Session,
            relock_on: RelockEvent::defaults(),
            origins: vec![OriginRule::Local],
            prompt: PromptMode::Any,
            burst: true,
            sign_session: Duration::ZERO,
        }
    }

    /// True when a request from `origin` passes the `origins` list.
    #[must_use]
    pub fn allows_origin(&self, origin: &Origin) -> bool {
        self.origins.iter().any(|rule| rule.allows(origin))
    }

    /// Applies a local override to a synced policy. Every field can only get stricter: the
    /// stricter gate wins, the shorter retention wins, relock events add up, origins
    /// intersect, and `gui-only` and "no burst" stick.
    #[must_use]
    pub fn tightened_by(&self, local: &PolicyOverride) -> Self {
        let gate = match local.gate {
            Some(gate) if gate.strictness() > self.gate.strictness() => gate,
            _ => self.gate,
        };
        let max_retain = local.max_retain.map_or(self.max_retain, |max| max.min(self.max_retain));
        let retain = local.retain.map_or(self.retain, |retain| retain.min(self.retain));
        let mut relock_on = self.relock_on.clone();
        relock_on.extend(local.relock_on.iter().flatten().copied());
        let origins = match &local.origins {
            // A local rule survives only if the synced policy also has it. Comparing rules
            // rather than the sets of hosts they match errs on the strict side.
            Some(local_rules) => {
                self.origins.iter().filter(|rule| local_rules.contains(rule)).cloned().collect()
            }
            None => self.origins.clone(),
        };
        Self {
            gate,
            retain: if gate.retypes_secret() { Retention::Never } else { retain.min(max_retain) },
            max_retain: if gate.retypes_secret() { Retention::Never } else { max_retain },
            relock_on,
            origins,
            prompt: if local.prompt == Some(PromptMode::GuiOnly) {
                PromptMode::GuiOnly
            } else {
                self.prompt
            },
            burst: self.burst
                && match local.burst {
                    Some(explicit) => explicit,
                    // A gate that became strict here drops the offer unless the local
                    // entry opts back in.
                    None => self.gate.retypes_secret() || !gate.retypes_secret(),
                },
            sign_session: if gate.retypes_secret() {
                Duration::ZERO
            } else {
                local.sign_session.map_or(self.sign_session, |cap| cap.min(self.sign_session))
            },
        }
    }
}

/// The fields a local configuration entry may set for a vault key. Absent fields keep the
/// synced value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyOverride {
    /// Stricter gate.
    pub gate: Option<Gate>,
    /// Shorter default retention.
    pub retain: Option<Retention>,
    /// Lower retention ceiling.
    pub max_retain: Option<Retention>,
    /// Additional relock events.
    pub relock_on: Option<BTreeSet<RelockEvent>>,
    /// Narrower origins.
    pub origins: Option<Vec<OriginRule>>,
    /// `gui-only`.
    pub prompt: Option<PromptMode>,
    /// `false` removes the burst offer.
    pub burst: Option<bool>,
    /// A shorter signing session, or zero for none.
    pub sign_session: Option<Duration>,
}

/// Every field of a policy as an override: what makes another policy at least as strict.
impl From<KeyPolicy> for PolicyOverride {
    fn from(policy: KeyPolicy) -> Self {
        let KeyPolicy { gate, retain, max_retain, relock_on, origins, prompt, burst, sign_session } =
            policy;
        Self {
            gate: Some(gate),
            retain: Some(retain),
            max_retain: Some(max_retain),
            relock_on: Some(relock_on),
            origins: Some(origins),
            prompt: Some(prompt),
            burst: Some(burst),
            sign_session: Some(sign_session),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn forwarded(names: &[&str]) -> Origin {
        Origin::Forwarded {
            host_key_fingerprint: "SHA256:hostfp".into(),
            host_names: names.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    #[test]
    fn gate_parses_displays_and_orders() {
        for gate in [Gate::None, Gate::Confirm, Gate::Passphrase, Gate::Master] {
            assert_eq!(gate.to_string().parse::<Gate>().unwrap(), gate);
        }
        assert!(Gate::None.strictness() < Gate::Confirm.strictness());
        assert!(Gate::Confirm.strictness() < Gate::Passphrase.strictness());
        assert_eq!(Gate::Passphrase.strictness(), Gate::Master.strictness());
        assert!(Gate::Master.retypes_secret());
        assert!(!Gate::Confirm.retypes_secret());
        assert_eq!(
            "strict".parse::<Gate>().unwrap_err(),
            "expected none | confirm | passphrase | master | received: \"strict\""
        );
    }

    #[test]
    fn retention_parses_aliases_and_orders_by_length() {
        assert_eq!("never".parse::<Retention>().unwrap(), Retention::Never);
        assert_eq!("0s".parse::<Retention>().unwrap(), Retention::Never);
        assert_eq!("session".parse::<Retention>().unwrap(), Retention::Session);
        assert_eq!("logout".parse::<Retention>().unwrap(), Retention::Session);
        let eight_hours = "8h".parse::<Retention>().unwrap();
        assert_eq!(eight_hours, Retention::For(Duration::from_secs(28_800)));
        assert_eq!(eight_hours.to_string(), "8h");
        assert!(Retention::Never < "1m".parse().unwrap());
        assert!("1m".parse::<Retention>().unwrap() < eight_hours);
        assert!(eight_hours < Retention::Session);
        assert_eq!(
            "forever".parse::<Retention>().unwrap_err(),
            "expected never | session | a duration such as 15m or 8h | received: \"forever\""
        );
    }

    #[test]
    fn retention_choices_stop_at_the_ceiling_and_include_the_default() {
        let labels = |max: &str, default: &str| -> Vec<String> {
            Retention::choices(max.parse().unwrap(), default.parse().unwrap())
                .iter()
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(labels("8h", "8h"), ["never", "15m", "1h", "4h", "8h"]);
        assert_eq!(labels("2h", "30m"), ["never", "15m", "30m", "1h", "2h"]);
        assert_eq!(labels("session", "8h"), ["never", "15m", "1h", "4h", "8h", "1d", "session"]);
        assert_eq!(labels("never", "never"), ["never"]);
        // A default above the ceiling is clamped, never offered.
        assert_eq!(labels("1h", "8h"), ["never", "15m", "1h"]);
    }

    #[test]
    fn relock_event_round_trips() {
        for event in [RelockEvent::ScreenLock, RelockEvent::Suspend, RelockEvent::Logout] {
            assert_eq!(event.to_string().parse::<RelockEvent>().unwrap(), event);
        }
        assert_eq!(
            "lock".parse::<RelockEvent>().unwrap_err(),
            "expected screen-lock | suspend | logout | received: \"lock\""
        );
    }

    #[test]
    fn the_default_relock_events_are_every_event_the_platform_reports() {
        let expected: &[RelockEvent] = if cfg!(target_os = "macos") {
            &[RelockEvent::ScreenLock, RelockEvent::Suspend]
        } else {
            &[RelockEvent::ScreenLock, RelockEvent::Suspend, RelockEvent::Logout]
        };
        let received: Vec<RelockEvent> = RelockEvent::defaults().into_iter().collect();
        assert_eq!(received, expected, "(RelockEvent::defaults): expected {expected:?}");
        assert_eq!(KeyPolicy::vault_default().relock_on, RelockEvent::defaults());
    }

    #[test]
    fn prompt_mode_round_trips() {
        for mode in [PromptMode::Any, PromptMode::GuiOnly] {
            assert_eq!(mode.to_string().parse::<PromptMode>().unwrap(), mode);
        }
        assert_eq!(
            "tty".parse::<PromptMode>().unwrap_err(),
            "expected any | gui-only | received: \"tty\""
        );
    }

    #[test]
    fn origin_rules_parse_and_display() {
        for text in [
            "local",
            "wsl",
            "container",
            "unknown",
            "forwarded:*.example.com",
            "forwarded:SHA256:abc",
        ] {
            assert_eq!(text.parse::<OriginRule>().unwrap().to_string(), text);
        }
        assert_eq!(
            "forwarded:Bastion.Example.COM".parse::<OriginRule>().unwrap(),
            OriginRule::ForwardedHost("bastion.example.com".into())
        );
        for text in ["", "remote", "forwarded:", "forwarded:a b", "Local"] {
            assert!(
                text.parse::<OriginRule>().is_err(),
                "expected error | received: Ok for {text:?}"
            );
        }
    }

    #[test]
    fn simple_rules_match_only_their_own_origin() {
        assert!(OriginRule::Local.allows(&Origin::Local));
        assert!(!OriginRule::Local.allows(&Origin::Wsl));
        assert!(!OriginRule::Local.allows(&Origin::Unknown));
        assert!(!OriginRule::Local.allows(&forwarded(&["localhost"])));
        assert!(OriginRule::Wsl.allows(&Origin::Wsl));
        assert!(OriginRule::Unknown.allows(&Origin::Unknown));
        assert!(!OriginRule::Unknown.allows(&Origin::Local));
    }

    #[test]
    fn the_container_rule_allows_containers_and_nothing_else_allows_them() {
        assert!(OriginRule::Container.allows(&Origin::Container));
        for rule in [OriginRule::Local, OriginRule::Wsl, OriginRule::Unknown] {
            assert!(!rule.allows(&Origin::Container), "(rule {rule})");
        }
        for origin in [Origin::Local, Origin::Wsl, Origin::Unknown, forwarded(&["hop"])] {
            assert!(!OriginRule::Container.allows(&origin), "(origin {})", origin.label());
        }
        // The default of a key is local only, which a container is not.
        assert!(!KeyPolicy::vault_default().allows_origin(&Origin::Container));
    }

    #[test]
    fn forwarded_host_rule_matches_any_resolved_name() {
        let rule: OriginRule = "forwarded:*.example.com".parse().unwrap();
        assert!(rule.allows(&forwarded(&["10.0.0.5", "Web1.Example.com"])));
        assert!(!rule.allows(&forwarded(&["example.com"])));
        assert!(!rule.allows(&Origin::Local));
    }

    #[test]
    fn host_on_another_port_is_matched_only_by_a_rule_that_names_the_port() {
        // A host on a port other than 22 is known as `[name]:port`: another server with
        // another host key, which a rule about the name alone does not cover.
        let other_port = forwarded(&["[bastion.example.com]:2222"]);
        for covering in ["forwarded:[bastion.example.com]:2222", "forwarded:[*.example.com]:2222"] {
            assert!(covering.parse::<OriginRule>().unwrap().allows(&other_port), "rule {covering}");
        }
        for not_covering in ["forwarded:bastion.example.com", "forwarded:*.example.com"] {
            let rule: OriginRule = not_covering.parse().unwrap();
            assert!(!rule.allows(&other_port), "rule {not_covering}");
        }
        assert_eq!(other_port.label(), "forwarded:[bastion.example.com]:2222");
        assert_eq!(
            "forwarded:[bastion.example.com]:2222".parse::<OriginRule>().unwrap().exact_host(),
            Some("[bastion.example.com]:2222")
        );
    }

    #[test]
    fn unresolved_host_matches_no_pattern_but_matches_its_fingerprint() {
        let unresolved = forwarded(&[]);
        assert!(!"forwarded:*".parse::<OriginRule>().unwrap().allows(&unresolved));
        assert!("forwarded:SHA256:hostfp".parse::<OriginRule>().unwrap().allows(&unresolved));
        assert!(!"forwarded:SHA256:other".parse::<OriginRule>().unwrap().allows(&unresolved));
    }

    #[test]
    fn exact_host_is_reported_only_without_wildcards() {
        assert_eq!(
            OriginRule::ForwardedHost("hop.example.com".into()).exact_host(),
            Some("hop.example.com")
        );
        assert_eq!(OriginRule::ForwardedHost("*.example.com".into()).exact_host(), None);
        assert_eq!(OriginRule::ForwardedFingerprint("SHA256:x".into()).exact_host(), None);
        assert_eq!(OriginRule::Local.exact_host(), None);
    }

    #[test]
    fn host_patterns_follow_openssh_wildcards() {
        assert!(host_pattern_matches("*", "anything"));
        assert!(host_pattern_matches("*", ""));
        assert!(host_pattern_matches("web?.example.com", "web1.example.com"));
        assert!(!host_pattern_matches("web?.example.com", "web10.example.com"));
        assert!(host_pattern_matches("*.jcpt.uk", "a.b.jcpt.uk"));
        assert!(!host_pattern_matches("*.jcpt.uk", "jcpt.uk"));
        assert!(host_pattern_matches("a*b*c", "aXXbYYc"));
        assert!(!host_pattern_matches("a*b*c", "aXXbYY"));
        assert!(host_pattern_matches("HOST", "host"));
        assert!(!host_pattern_matches("", "host"));
        // A long run of stars must not blow up.
        assert!(host_pattern_matches(&"*".repeat(64), ""));
        assert!(!host_pattern_matches(&format!("{}z", "*a".repeat(20)), &"a".repeat(40)));
    }

    #[test]
    fn origin_labels_are_short_and_stable() {
        assert_eq!(Origin::Local.label(), "local");
        assert_eq!(Origin::Wsl.label(), "wsl");
        assert_eq!(Origin::Container.label(), "container");
        assert_eq!(Origin::Unknown.label(), "unknown");
        assert_eq!(forwarded(&["hop", "10.0.0.1"]).label(), "forwarded:hop");
        assert_eq!(forwarded(&[]).label(), "forwarded:SHA256:hostfp");
    }

    fn synced_policy() -> KeyPolicy {
        KeyPolicy {
            gate: Gate::Confirm,
            retain: "8h".parse().unwrap(),
            max_retain: Retention::Session,
            relock_on: BTreeSet::from([RelockEvent::Suspend]),
            origins: vec![OriginRule::Local, OriginRule::Wsl],
            prompt: PromptMode::Any,
            burst: true,
            sign_session: Duration::ZERO,
        }
    }

    #[test]
    fn empty_override_changes_nothing() {
        assert_eq!(synced_policy().tightened_by(&PolicyOverride::default()), synced_policy());
    }

    #[test]
    fn override_can_tighten_every_field() {
        let tightened = synced_policy().tightened_by(&PolicyOverride {
            gate: None,
            retain: Some("1h".parse().unwrap()),
            max_retain: Some("4h".parse().unwrap()),
            relock_on: Some(BTreeSet::from([RelockEvent::ScreenLock])),
            origins: Some(vec![OriginRule::Local]),
            prompt: Some(PromptMode::GuiOnly),
            burst: Some(false),
            sign_session: None,
        });
        assert_eq!(tightened.gate, Gate::Confirm);
        assert_eq!(tightened.retain.to_string(), "1h");
        assert_eq!(tightened.max_retain.to_string(), "4h");
        assert_eq!(
            tightened.relock_on,
            BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend])
        );
        assert_eq!(tightened.origins, [OriginRule::Local]);
        assert_eq!(tightened.prompt, PromptMode::GuiOnly);
        assert!(!tightened.burst);
    }

    #[test]
    fn override_cannot_loosen_anything() {
        let loosened = synced_policy().tightened_by(&PolicyOverride {
            gate: Some(Gate::None),
            retain: Some(Retention::Session),
            max_retain: Some(Retention::Session),
            relock_on: Some(BTreeSet::new()),
            origins: Some(vec![
                OriginRule::Local,
                OriginRule::Wsl,
                OriginRule::Unknown,
                OriginRule::ForwardedHost("*".into()),
            ]),
            prompt: Some(PromptMode::Any),
            burst: Some(true),
            sign_session: None,
        });
        assert_eq!(loosened, synced_policy());
    }

    #[test]
    fn two_policies_combine_to_the_stricter_of_each_field_in_either_order() {
        let signing = KeyPolicy { sign_session: Duration::from_secs(600), ..synced_policy() };
        let other = KeyPolicy {
            gate: Gate::None,
            retain: "1h".parse().unwrap(),
            max_retain: "4h".parse().unwrap(),
            relock_on: BTreeSet::from([RelockEvent::ScreenLock]),
            origins: vec![OriginRule::Local],
            prompt: PromptMode::GuiOnly,
            burst: false,
            sign_session: Duration::from_secs(60),
        };
        let expected = KeyPolicy {
            gate: signing.gate,
            relock_on: BTreeSet::from([RelockEvent::ScreenLock, RelockEvent::Suspend]),
            ..other.clone()
        };
        assert_eq!(signing.tightened_by(&other.clone().into()), expected, "(other on top)");
        assert_eq!(other.tightened_by(&signing.into()), expected, "(other first)");
    }

    #[test]
    fn retyping_gate_forces_no_retention_and_no_burst() {
        let strict = synced_policy().tightened_by(&PolicyOverride {
            gate: Some(Gate::Master),
            ..PolicyOverride::default()
        });
        assert_eq!(strict.gate, Gate::Master);
        assert_eq!(strict.retain, Retention::Never);
        assert_eq!(strict.max_retain, Retention::Never);
        assert!(!strict.burst);

        // Burst on a strict key is an explicit opt-in.
        let strict_with_burst = synced_policy().tightened_by(&PolicyOverride {
            gate: Some(Gate::Master),
            burst: Some(true),
            ..PolicyOverride::default()
        });
        assert!(strict_with_burst.burst);
    }

    #[test]
    fn vault_default_is_confirm_and_local_only() {
        let policy = KeyPolicy::vault_default();
        assert_eq!(policy.gate, Gate::Confirm);
        assert!(policy.allows_origin(&Origin::Local));
        assert!(!policy.allows_origin(&Origin::Wsl));
        assert!(!policy.allows_origin(&Origin::Unknown));
        assert!(!policy.allows_origin(&forwarded(&["anything"])));
    }
}

#[cfg(test)]
mod sign_session_tests {
    use super::*;

    #[test]
    fn a_sign_session_is_off_or_at_most_a_working_day() {
        assert_eq!(parse_sign_session("off"), Ok(Duration::ZERO));
        assert_eq!(parse_sign_session("0s"), Ok(Duration::ZERO));
        assert_eq!(parse_sign_session("1h30m"), Ok(Duration::from_secs(5400)));
        assert_eq!(parse_sign_session("8h"), Ok(MAX_SIGN_SESSION));
        for text in ["9h", "session", ""] {
            assert_eq!(
                parse_sign_session(text),
                Err(format!("expected off | a duration up to 8h | received: {text:?}")),
            );
        }
        assert_eq!(format_sign_session(Duration::ZERO), "off");
        assert_eq!(format_sign_session(Duration::from_secs(3600)), "1h");
    }

    #[test]
    fn a_local_override_can_only_shorten_a_signing_session() {
        let hour = Duration::from_secs(3600);
        let synced = KeyPolicy { sign_session: hour, ..KeyPolicy::vault_default() };
        let tightened = |sign_session, gate| {
            synced
                .tightened_by(&PolicyOverride { sign_session, gate, ..PolicyOverride::default() })
                .sign_session
        };
        assert_eq!(tightened(None, None), hour);
        assert_eq!(tightened(Some(Duration::ZERO), None), Duration::ZERO);
        assert_eq!(tightened(Some(hour * 2), None), hour, "(longer): expected no change");
        assert_eq!(tightened(None, Some(Gate::Master)), Duration::ZERO, "(retyping gate)");
    }
}
