// SPDX-License-Identifier: GPL-3.0-or-later

//! The WSL listeners that connected, and whether the daemon takes their version.
//!
//! The listener inside WSL and the daemon are installed apart, so one is older for a while
//! after an update. A hello names the listener's version; this holds it against the daemon's
//! by the rule of [`chaveiro_core::version_skew`], refuses a listener two releases apart, and
//! keeps what each distribution's listener last said for `chaveiro status`.
//!
//! A hello is a claim: any program of the user can open the WSL pipe and name any
//! distribution, so what is kept here is what clients said, never a verified identity. The
//! tables are bounded, and neither the table nor the log can be filled to hide a real
//! listener: the table evicts the entry seen longest ago, and a refusal is logged on a
//! budget of its own, whether or not its entry was stored.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use chaveiro_core::version_skew::{
    Compatibility, ListenerVersion, judge_listener, too_far_message,
};
use chaveiro_core::wsl_hello::Hello;
use chaveiro_proto::{WslCompatibility, WslListener};

use crate::diagnostics;

/// Most distributions kept. A real machine has a handful; one past the bound takes the place
/// of the one seen longest ago.
const MAX_LISTENERS: usize = 16;

/// How long a refusal of one (distribution, version) is not logged again.
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Most (distribution, version) pairs remembered as logged.
const MAX_LOGGED: usize = 64;

/// Most refusals logged in one [`LOG_INTERVAL`] in all, whatever the pairs: made-up names
/// cannot turn the log into a flood.
const LOG_BUDGET: usize = 20;

/// What the daemon does with a connection whose hello it has read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Serve it.
    Serve,
    /// Refuse it, telling why in these words.
    Refuse(String),
}

/// What is kept of the last hello of a distribution.
struct Entry {
    listener: WslListener,
    /// When it was last seen: a count that only grows, so the oldest is the least recent.
    last_seen: u64,
}

#[derive(Default)]
struct State {
    seen: BTreeMap<Option<String>, Entry>,
    clock: u64,
    /// When each (distribution, version) was last logged as refused.
    logged: BTreeMap<(Option<String>, String), Instant>,
    /// The start of the interval the budget counts in, and the lines logged in it.
    budget_since: Option<Instant>,
    budget_used: usize,
}

/// Where the lines go: the daemon's log, or a test's list.
type Report = dyn Fn(&str) + Send + Sync;

/// The listeners seen since the daemon started, one per distribution, and the version they
/// are held against.
pub(crate) struct WslListeners {
    agent_version: String,
    state: Mutex<State>,
    report: Box<Report>,
}

impl WslListeners {
    /// A registry that holds listeners against `agent_version` and logs to the daemon's log.
    pub(crate) fn new(agent_version: String) -> Self {
        Self::reporting_to(
            agent_version,
            Box::new(|line| diagnostics::warning(format_args!("{line}"))),
        )
    }

    /// Like [`WslListeners::new`], with the lines sent to `report`.
    pub(crate) fn reporting_to(agent_version: String, report: Box<Report>) -> Self {
        Self { agent_version, state: Mutex::new(State::default()), report }
    }

    /// Decides on the connection `hello` opens and records what it said. A listener that
    /// reports no version, as every one from before the field, is served.
    pub(crate) fn admit(&self, hello: &Hello) -> Admission {
        self.admit_at(hello, Instant::now())
    }

    /// [`WslListeners::admit`] at the time `now`.
    fn admit_at(&self, hello: &Hello, now: Instant) -> Admission {
        let judged = judge_listener(&self.agent_version, hello.listener_version.as_deref());
        let compatibility = match judged {
            ListenerVersion::Reported(Compatibility::Same) => WslCompatibility::Same,
            ListenerVersion::Reported(Compatibility::Compatible) => WslCompatibility::Compatible,
            ListenerVersion::Reported(Compatibility::TooFar) => WslCompatibility::Refused,
            ListenerVersion::Unknown => WslCompatibility::Unknown,
        };
        let listener = WslListener {
            distribution: hello.distribution.clone(),
            version: hello.listener_version.clone(),
            compatibility,
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.remember(listener);
        if compatibility != WslCompatibility::Refused {
            return Admission::Serve;
        }
        let version = hello.listener_version.clone().unwrap_or_default();
        let message = too_far_message(&self.agent_version, &version);
        // Whether to say it is not whether it was stored: a refusal is told even when the
        // table is busy with other names, and a client that retries is told once an interval.
        if state.may_log(hello.distribution.clone(), version, now) {
            let whose = hello
                .distribution
                .as_deref()
                .map_or_else(String::new, |name| format!(" of {name}"));
            (self.report)(&format!(
                "connections from the WSL listener{whose} are refused: {message}"
            ));
        }
        Admission::Refuse(message)
    }

    /// What each distribution's listener last said, in the order of their names. These are
    /// the names clients claimed.
    pub(crate) fn snapshot(&self) -> Vec<WslListener> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.seen.values().map(|entry| entry.listener.clone()).collect()
    }
}

impl State {
    /// Keeps `listener` as the last word of its distribution, in the place of the one seen
    /// longest ago when the table is full.
    fn remember(&mut self, listener: WslListener) {
        self.clock += 1;
        let key = listener.distribution.clone();
        if !self.seen.contains_key(&key) && self.seen.len() >= MAX_LISTENERS {
            let oldest = self
                .seen
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key, Entry { listener, last_seen: self.clock });
    }

    /// Whether a refusal of `version` for `distribution` is logged now: not when that pair
    /// was logged within [`LOG_INTERVAL`], and not past [`LOG_BUDGET`] lines in an interval
    /// whatever the pair. Counts it when it is.
    fn may_log(&mut self, distribution: Option<String>, version: String, now: Instant) -> bool {
        let key = (distribution, version);
        if self.logged.get(&key).is_some_and(|at| now.duration_since(*at) < LOG_INTERVAL) {
            return false;
        }
        if self.budget_since.is_none_or(|since| now.duration_since(since) >= LOG_INTERVAL) {
            self.budget_since = Some(now);
            self.budget_used = 0;
        }
        if self.budget_used >= LOG_BUDGET {
            return false;
        }
        self.budget_used += 1;
        if self.logged.len() >= MAX_LOGGED && !self.logged.contains_key(&key) {
            let oldest = self.logged.iter().min_by_key(|(_, at)| **at).map(|(key, _)| key.clone());
            if let Some(oldest) = oldest {
                self.logged.remove(&oldest);
            }
        }
        self.logged.insert(key, now);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn hello_of(distribution: Option<&str>, version: Option<&str>) -> Hello {
        Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: distribution.map(str::to_owned),
            listener_version: version.map(str::to_owned),
            ..Hello::default()
        }
    }

    fn registry() -> WslListeners {
        WslListeners::new("0.4.2".to_owned())
    }

    /// A registry whose log lines a test reads.
    fn registry_with_log() -> (WslListeners, Arc<Mutex<Vec<String>>>) {
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&lines);
        let listeners = WslListeners::reporting_to(
            "0.4.2".to_owned(),
            Box::new(move |line| sink.lock().unwrap().push(line.to_owned())),
        );
        (listeners, lines)
    }

    #[test]
    fn the_same_version_is_served_and_recorded_as_the_same() {
        let listeners = registry();
        assert_eq!(listeners.admit(&hello_of(Some("Ubuntu"), Some("0.4.2"))), Admission::Serve);
        assert_eq!(
            listeners.snapshot(),
            [WslListener {
                distribution: Some("Ubuntu".to_owned()),
                version: Some("0.4.2".to_owned()),
                compatibility: WslCompatibility::Same,
            }]
        );
    }

    #[test]
    fn a_listener_one_release_older_or_newer_is_served_and_recorded_as_compatible() {
        let listeners = registry();
        assert_eq!(listeners.admit(&hello_of(Some("Old"), Some("0.3.9"))), Admission::Serve);
        assert_eq!(listeners.admit(&hello_of(Some("New"), Some("0.5.0"))), Admission::Serve);
        assert_eq!(listeners.admit(&hello_of(Some("Patch"), Some("0.4.0"))), Admission::Serve);
        let states: Vec<_> = listeners
            .snapshot()
            .into_iter()
            .map(|listener| (listener.distribution.unwrap(), listener.compatibility))
            .collect();
        assert_eq!(
            states,
            [
                ("New".to_owned(), WslCompatibility::Compatible),
                ("Old".to_owned(), WslCompatibility::Compatible),
                ("Patch".to_owned(), WslCompatibility::Compatible),
            ]
        );
    }

    #[test]
    fn a_listener_two_releases_apart_is_refused_with_both_versions_named() {
        let listeners = registry();
        for apart in ["0.2.0", "0.6.1"] {
            let Admission::Refuse(message) =
                listeners.admit(&hello_of(Some("Ubuntu"), Some(apart)))
            else {
                panic!(
                    "(listener {apart} against agent 0.4.2): expected a refusal | received: served"
                );
            };
            assert!(
                message.contains("0.4.2") && message.contains(apart),
                "(refusal): expected both versions | received: {message}"
            );
        }
        assert_eq!(listeners.snapshot()[0].compatibility, WslCompatibility::Refused);
    }

    #[test]
    fn a_listener_that_reports_no_version_is_served_as_unknown() {
        let listeners = registry();
        assert_eq!(listeners.admit(&hello_of(Some("Ubuntu"), None)), Admission::Serve);
        assert_eq!(listeners.admit(&hello_of(Some("Junk"), Some("soon"))), Admission::Serve);
        let states: Vec<_> =
            listeners.snapshot().into_iter().map(|listener| listener.compatibility).collect();
        assert_eq!(states, [WslCompatibility::Unknown, WslCompatibility::Unknown]);
    }

    #[test]
    fn a_suffix_on_the_same_numbers_is_a_difference_status_shows() {
        let listeners = registry();
        assert_eq!(
            listeners.admit(&hello_of(Some("Ubuntu"), Some("0.4.2-anything"))),
            Admission::Serve
        );
        assert_eq!(listeners.snapshot()[0].compatibility, WslCompatibility::Compatible);
    }

    #[test]
    fn a_distribution_keeps_its_last_word_only() {
        let listeners = registry();
        listeners.admit(&hello_of(Some("Ubuntu"), Some("0.2.0")));
        listeners.admit(&hello_of(Some("Ubuntu"), Some("0.4.2")));
        let seen = listeners.snapshot();
        assert_eq!(seen.len(), 1, "(one distribution): expected one entry | received: {seen:?}");
        assert_eq!(seen[0].compatibility, WslCompatibility::Same);
    }

    #[test]
    fn the_table_is_bounded_and_drops_the_entry_seen_longest_ago() {
        let listeners = registry();
        for index in 0..MAX_LISTENERS {
            listeners.admit(&hello_of(Some(&format!("distro-{index:02}")), Some("0.4.2")));
        }
        // The first one speaks again, so it is no longer the one seen longest ago.
        listeners.admit(&hello_of(Some("distro-00"), Some("0.4.2")));
        listeners.admit(&hello_of(Some("one-more"), Some("0.4.2")));
        let names: Vec<_> = listeners
            .snapshot()
            .into_iter()
            .map(|listener| listener.distribution.unwrap())
            .collect();
        assert_eq!(names.len(), MAX_LISTENERS, "received: {names:?}");
        assert!(names.contains(&"distro-00".to_owned()), "(kept): received: {names:?}");
        assert!(names.contains(&"one-more".to_owned()), "(newcomer): received: {names:?}");
        assert!(!names.contains(&"distro-01".to_owned()), "(evicted): received: {names:?}");
    }

    #[test]
    fn a_refusal_past_the_cap_is_stored_and_logged() {
        let (listeners, lines) = registry_with_log();
        for index in 0..(MAX_LISTENERS + 10) {
            listeners.admit(&hello_of(Some(&format!("made-up-{index}")), Some("0.4.2")));
        }
        let admission = listeners.admit(&hello_of(Some("Ubuntu"), Some("0.9.0")));
        assert!(matches!(admission, Admission::Refuse(_)), "received: {admission:?}");
        let shown = listeners
            .snapshot()
            .into_iter()
            .find(|listener| listener.distribution.as_deref() == Some("Ubuntu"));
        assert_eq!(
            shown.map(|listener| listener.compatibility),
            Some(WslCompatibility::Refused),
            "(table full of other names): expected the refused listener in the status"
        );
        let lines = lines.lock().unwrap().clone();
        assert_eq!(lines.len(), 1, "(log): expected one line | received: {lines:?}");
        assert!(
            lines[0].contains("Ubuntu") && lines[0].contains("0.4.2") && lines[0].contains("0.9.0"),
            "(log line): expected the name and both versions | received: {}",
            lines[0]
        );
    }

    #[test]
    fn a_retrying_client_is_logged_once_an_interval_even_when_it_alternates_versions() {
        let (listeners, lines) = registry_with_log();
        let started = Instant::now();
        for attempt in 0..200_u32 {
            // Two refused versions under one name, a second apart.
            let version = if attempt % 2 == 0 { "0.9.0" } else { "0.1.0" };
            let at = started + Duration::from_secs(u64::from(attempt) % 50);
            listeners.admit_at(&hello_of(Some("Ubuntu"), Some(version)), at);
        }
        let logged = lines.lock().unwrap().len();
        assert_eq!(
            logged, 2,
            "(200 attempts in 50 s, two versions): expected one line per version | received: {logged}"
        );
        // An interval later each says it again, once.
        let later = started + LOG_INTERVAL + Duration::from_secs(1);
        listeners.admit_at(&hello_of(Some("Ubuntu"), Some("0.9.0")), later);
        listeners.admit_at(&hello_of(Some("Ubuntu"), Some("0.9.0")), later);
        assert_eq!(lines.lock().unwrap().len(), 3);
    }

    #[test]
    fn made_up_names_cannot_flood_the_log() {
        let (listeners, lines) = registry_with_log();
        let started = Instant::now();
        for index in 0..500 {
            let name = format!("made-up-{index}");
            listeners.admit_at(&hello_of(Some(&name), Some("0.9.0")), started);
        }
        let logged = lines.lock().unwrap().len();
        assert_eq!(
            logged, LOG_BUDGET,
            "(500 refused names in one interval): expected the budget | received: {logged}"
        );
        // The budget starts over with the next interval, and the pairs remembered stay bounded.
        listeners.admit_at(
            &hello_of(Some("Ubuntu"), Some("0.9.0")),
            started + LOG_INTERVAL + Duration::from_secs(1),
        );
        assert_eq!(lines.lock().unwrap().len(), LOG_BUDGET + 1);
        let remembered = listeners.state.lock().unwrap().logged.len();
        assert!(remembered <= MAX_LOGGED, "(pairs kept): received: {remembered}");
    }
}
