// SPDX-License-Identifier: GPL-3.0-or-later

//! The WSL listeners that connected, and whether the daemon takes their version.
//!
//! The listener inside WSL and the daemon are installed apart, so one is older for a while
//! after an update. A hello names the listener's version; this holds it against the daemon's
//! by the rule of [`chaveiro_core::version_skew`], refuses a listener two releases apart, and
//! keeps what each distribution's listener last said for `chaveiro status`.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use chaveiro_core::version_skew::{
    Compatibility, ListenerVersion, judge_listener, too_far_message,
};
use chaveiro_core::wsl_hello::Hello;
use chaveiro_proto::{WslCompatibility, WslListener};

use crate::diagnostics;

/// Most distributions kept. A hello is a claim that any program of the user can make, so what
/// is kept of them is bounded; a real machine has a handful of distributions.
const MAX_LISTENERS: usize = 16;

/// What the daemon does with a connection whose hello it has read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Admission {
    /// Serve it.
    Serve,
    /// Refuse it, telling why in these words.
    Refuse(String),
}

/// The listeners seen since the daemon started, one per distribution, and the version they
/// are held against.
pub(crate) struct WslListeners {
    agent_version: String,
    seen: Mutex<BTreeMap<Option<String>, WslListener>>,
}

impl WslListeners {
    /// A registry that holds listeners against `agent_version`.
    pub(crate) fn new(agent_version: String) -> Self {
        Self { agent_version, seen: Mutex::new(BTreeMap::new()) }
    }

    /// Decides on the connection `hello` opens and records what it said. A listener that
    /// reports no version, as every one from before the field, is served.
    pub(crate) fn admit(&self, hello: &Hello) -> Admission {
        let judged = judge_listener(&self.agent_version, hello.listener_version.as_deref());
        let compatibility = match judged {
            ListenerVersion::Reported(Compatibility::Same) => WslCompatibility::Same,
            ListenerVersion::Reported(Compatibility::Compatible) => WslCompatibility::Compatible,
            ListenerVersion::Reported(Compatibility::TooFar) => WslCompatibility::Refused,
            ListenerVersion::Unknown => WslCompatibility::Unknown,
        };
        let now = WslListener {
            distribution: hello.distribution.clone(),
            version: hello.listener_version.clone(),
            compatibility,
        };
        let changed = self.remember(now.clone());
        if compatibility != WslCompatibility::Refused {
            return Admission::Serve;
        }
        let message = too_far_message(
            &self.agent_version,
            hello.listener_version.as_deref().unwrap_or_default(),
        );
        // A client that retries would repeat the line for every attempt.
        if changed {
            let whose =
                now.distribution.as_deref().map_or_else(String::new, |name| format!(" of {name}"));
            diagnostics::warning(format_args!(
                "connections from the WSL listener{whose} are refused: {message}"
            ));
        }
        Admission::Refuse(message)
    }

    /// Keeps `listener` as the last word of its distribution. Whether that changed what was
    /// kept.
    fn remember(&self, listener: WslListener) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let key = listener.distribution.clone();
        // Nothing is kept for one over the bound, so nothing changed.
        if !seen.contains_key(&key) && seen.len() >= MAX_LISTENERS {
            return false;
        }
        seen.insert(key, listener.clone()).as_ref() != Some(&listener)
    }

    /// What each distribution's listener last said, in the order of their names.
    pub(crate) fn snapshot(&self) -> Vec<WslListener> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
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
    fn a_distribution_keeps_its_last_word_only() {
        let listeners = registry();
        listeners.admit(&hello_of(Some("Ubuntu"), Some("0.2.0")));
        listeners.admit(&hello_of(Some("Ubuntu"), Some("0.4.2")));
        let seen = listeners.snapshot();
        assert_eq!(seen.len(), 1, "(one distribution): expected one entry | received: {seen:?}");
        assert_eq!(seen[0].compatibility, WslCompatibility::Same);
    }

    #[test]
    fn the_distributions_kept_are_bounded() {
        let listeners = registry();
        for index in 0..(MAX_LISTENERS + 10) {
            listeners.admit(&hello_of(Some(&format!("distro-{index}")), Some("0.4.2")));
        }
        assert_eq!(listeners.snapshot().len(), MAX_LISTENERS);
        // A listener already kept still updates, and one over the bound is still judged.
        assert!(matches!(
            listeners.admit(&hello_of(Some("one-more"), Some("0.9.0"))),
            Admission::Refuse(_)
        ));
    }
}
