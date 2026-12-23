// SPDX-License-Identifier: GPL-3.0-or-later

//! Signing sessions: hours, not seconds, of file signatures from one terminal.
//!
//! A [burst](crate::burst) covers the run of one tool: `git rebase` signing every commit.
//! Two `git commit` typed one after the other in the same shell share no parent below that
//! shell, so a burst does not cover the second. A signing session is anchored on the shell
//! (or on the program that runs `git`, such as an editor) and lasts as long as the key's
//! `sign_session` says. It covers one key, one origin and one SSHSIG namespace, so it never
//! covers a login.

use std::time::{Duration, Instant};

use crate::burst::{Lineage, ProcessIdentity};
use crate::policy::{KeyPolicy, Origin};

/// Programs every other program of the user descends from. A session anchored on one would
/// cover far more than the terminal the user approved.
const SHARED_ANCESTORS: [&str; 10] = [
    "explorer",
    "systemd",
    "init",
    "launchd",
    "services",
    "svchost",
    "winlogon",
    "gnome-shell",
    "plasmashell",
    "cron",
];

/// The process a session is anchored on, and its name for the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAnchor {
    /// The process.
    pub identity: ProcessIdentity,
    /// Its name.
    pub program: String,
}

/// The process to anchor a session on for a request of `lineage`, whose ancestors are named
/// `names`, nearest first: the nearest ancestor that is not `git` itself. For a commit typed
/// in a terminal that is the shell.
///
/// Git Bash on Windows runs every command under a copy of the shell that waits for it (MSYS
/// forks to start a program), so there the shell is the `bash.exe` above the first one.
///
/// `None`, so that no session is offered, when there is no such process, when its identity
/// cannot be told from a recycled process id, or when it is one that everything of the user's
/// runs under.
#[must_use]
pub fn session_anchor(lineage: &Lineage, names: &[String]) -> Option<SessionAnchor> {
    let plain = |name: &str| {
        let name = name.to_ascii_lowercase();
        name.strip_suffix(".exe").map(str::to_owned).unwrap_or(name)
    };
    let mut chain =
        lineage.ancestors.iter().zip(names).skip_while(|(_, name)| plain(name) == "git");
    let mut found = chain.next()?;
    if ["bash.exe", "sh.exe"].iter().any(|shell| found.1.eq_ignore_ascii_case(shell))
        && let Some(above) = chain.next().filter(|above| above.1.eq_ignore_ascii_case(found.1))
    {
        found = above;
    }
    let (identity, name) = found;
    let shared = identity.pid <= 1 || SHARED_ANCESTORS.contains(&plain(name).as_str());
    (!shared && identity.start_time.is_some())
        .then(|| SessionAnchor { identity: *identity, program: name.clone() })
}

/// What one session allows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionScope<K> {
    /// The key.
    pub key: K,
    /// Where the requests come from.
    pub origin: Origin,
    /// The SSHSIG namespace, such as `git`.
    pub namespace: String,
}

#[derive(Debug)]
struct Session<K> {
    scope: SessionScope<K>,
    anchor: SessionAnchor,
    /// The key's policy when the session was approved: any change to it ends the session.
    policy: KeyPolicy,
    expires_at: Instant,
    /// The same deadline by the wall clock, which goes on while the machine sleeps.
    expires_unix: u64,
}

impl<K> Session<K> {
    fn remaining(&self, now: Instant, unix_now: u64) -> Duration {
        let monotonic = self.expires_at.saturating_duration_since(now);
        monotonic.min(Duration::from_secs(self.expires_unix.saturating_sub(unix_now)))
    }
}

/// A session in force, for `chaveiro status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInForce<K> {
    /// What it allows.
    pub scope: SessionScope<K>,
    /// The name of the process it is anchored on.
    pub program: String,
    /// Its process id.
    pub pid: u32,
    /// How long it has left.
    pub remaining: Duration,
}

/// The live signing sessions.
#[derive(Debug)]
pub struct SignSessions<K> {
    sessions: Vec<Session<K>>,
}

impl<K> Default for SignSessions<K> {
    fn default() -> Self {
        Self { sessions: Vec::new() }
    }
}

impl<K: PartialEq + Clone> SignSessions<K> {
    /// Records a session of `policy.sign_session` from `now`. A zero duration records
    /// nothing. One of the same scope and anchor is replaced.
    pub fn grant(
        &mut self,
        scope: SessionScope<K>,
        anchor: SessionAnchor,
        policy: &KeyPolicy,
        now: Instant,
        unix_now: u64,
    ) {
        self.prune(now, unix_now);
        let duration = policy.sign_session;
        let Some(expires_at) = now.checked_add(duration).filter(|_| !duration.is_zero()) else {
            return;
        };
        self.sessions.retain(|held| held.scope != scope || held.anchor != anchor);
        self.sessions.push(Session {
            scope,
            anchor,
            policy: policy.clone(),
            expires_at,
            expires_unix: unix_now.saturating_add(duration.as_secs()),
        });
    }

    /// True when a session covers a request for `scope` by `lineage`, under the policy the
    /// session was approved under: the anchor is one of the request's ancestors.
    pub fn covers(
        &mut self,
        scope: &SessionScope<K>,
        lineage: &Lineage,
        policy: &KeyPolicy,
        now: Instant,
        unix_now: u64,
    ) -> bool {
        self.prune(now, unix_now);
        self.sessions.iter().any(|session| {
            session.scope == *scope
                && session.policy == *policy
                && lineage
                    .ancestors
                    .iter()
                    .any(|ancestor| ancestor.is_same_process(&session.anchor.identity))
        })
    }

    /// The sessions whose key `still_holds` under the policy they were approved under.
    pub fn in_force(
        &mut self,
        now: Instant,
        unix_now: u64,
        still_holds: impl Fn(&K, &KeyPolicy) -> bool,
    ) -> Vec<SessionInForce<K>> {
        self.prune(now, unix_now);
        self.sessions
            .iter()
            .filter(|session| still_holds(&session.scope.key, &session.policy))
            .map(|session| SessionInForce {
                scope: session.scope.clone(),
                program: session.anchor.program.clone(),
                pid: session.anchor.identity.pid,
                remaining: session.remaining(now, unix_now),
            })
            .collect()
    }

    /// Ends every session of `key`.
    pub fn revoke(&mut self, key: &K) {
        self.sessions.retain(|session| session.scope.key != *key);
    }

    fn prune(&mut self, now: Instant, unix_now: u64) {
        self.sessions.retain(|session| !session.remaining(now, unix_now).is_zero());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIX: u64 = 1_000_000;

    const fn process(pid: u32) -> ProcessIdentity {
        ProcessIdentity { pid, start_time: Some(pid as u64 * 10) }
    }

    fn lineage(ancestors: &[u32]) -> Lineage {
        Lineage {
            process: process(900),
            process_group: None,
            ancestors: ancestors.iter().copied().map(process).collect(),
        }
    }

    fn names(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn scope(namespace: &str) -> SessionScope<&'static str> {
        SessionScope { key: "git", origin: Origin::Local, namespace: namespace.to_owned() }
    }

    fn policy() -> KeyPolicy {
        KeyPolicy { sign_session: Duration::from_secs(3600), ..KeyPolicy::vault_default() }
    }

    #[test]
    fn the_anchor_is_the_first_ancestor_that_is_not_git() {
        let anchor = session_anchor(&lineage(&[5, 4, 3]), &names(&["git.exe", "Git", "bash"]));
        assert_eq!(
            anchor,
            Some(SessionAnchor { identity: process(3), program: "bash".to_owned() }),
            "(git, git, bash): expected the shell"
        );
    }

    /// The chain of a `git commit` typed in Git Bash: the `bash.exe` above `git` is new
    /// for each command.
    #[test]
    fn under_git_bash_the_anchor_is_the_shell_above_the_fork_of_one_command() {
        let chain = names(&["git.exe", "bash.exe", "bash.exe", "bash.exe", "mintty.exe"]);
        let anchor = session_anchor(&lineage(&[9, 8, 7, 6, 5]), &chain).map(|a| a.identity);
        assert_eq!(anchor, Some(process(7)), "(Git Bash): expected the shell of the terminal");
        // On Unix a script's shell is itself the anchor.
        let script = session_anchor(&lineage(&[9, 8]), &names(&["bash", "bash"]));
        assert_eq!(script.map(|a| a.identity), Some(process(9)));
    }

    #[test]
    fn no_session_is_anchored_on_what_every_program_runs_under() {
        for (ancestors, chain) in [
            (vec![5_u32, 4], vec!["git", "explorer.exe"]),
            (vec![5, 4], vec!["git", "systemd"]),
            (vec![5, 1], vec!["git", "bash"]),
            (vec![5], vec!["git"]),
        ] {
            assert_eq!(
                session_anchor(&lineage(&ancestors), &names(&chain)),
                None,
                "({chain:?}): expected no anchor"
            );
        }
        let mut unread = lineage(&[5]);
        unread.ancestors[0].start_time = None;
        assert_eq!(session_anchor(&unread, &names(&["bash"])), None, "(start time unread)");
    }

    #[test]
    fn a_session_covers_later_commands_of_the_shell_for_its_key_origin_and_namespace() {
        let now = Instant::now();
        let mut sessions = SignSessions::default();
        let anchor = SessionAnchor { identity: process(3), program: "bash".to_owned() };
        sessions.grant(scope("git"), anchor, &policy(), now, UNIX);

        // A second `git commit`: another git, the same shell.
        let later = lineage(&[8, 3, 2]);
        assert!(sessions.covers(&scope("git"), &later, &policy(), now, UNIX));
        assert!(!sessions.covers(&scope("file"), &later, &policy(), now, UNIX), "(namespace)");
        let other_key = SessionScope { key: "infra", ..scope("git") };
        assert!(!sessions.covers(&other_key, &later, &policy(), now, UNIX), "(key)");
        let wsl = SessionScope { origin: Origin::Wsl, ..scope("git") };
        assert!(!sessions.covers(&wsl, &later, &policy(), now, UNIX), "(origin)");
        assert!(!sessions.covers(&scope("git"), &lineage(&[8, 7]), &policy(), now, UNIX));
        let changed = KeyPolicy { burst: false, ..policy() };
        assert!(!sessions.covers(&scope("git"), &later, &changed, now, UNIX), "(policy)");
    }

    #[test]
    fn a_session_ends_by_either_clock_and_when_revoked() {
        let now = Instant::now();
        let mut sessions = SignSessions::default();
        let anchor = SessionAnchor { identity: process(3), program: "bash".to_owned() };
        sessions.grant(scope("git"), anchor.clone(), &policy(), now, UNIX);
        let listed = sessions.in_force(now + Duration::from_secs(600), UNIX + 600, |_, _| true);
        assert_eq!(listed[0].remaining, Duration::from_secs(3000));
        assert_eq!((listed[0].program.as_str(), listed[0].pid), ("bash", 3));
        assert!(sessions.in_force(now, UNIX, |_, _| false).is_empty(), "(key changed)");

        // The machine slept: the wall clock is past the hour, the monotonic one is not.
        assert!(!sessions.covers(&scope("git"), &lineage(&[3]), &policy(), now, UNIX + 3600));

        sessions.grant(scope("git"), anchor.clone(), &policy(), now, UNIX);
        let after = now + Duration::from_secs(3600);
        assert!(!sessions.covers(&scope("git"), &lineage(&[3]), &policy(), after, UNIX));

        sessions.grant(scope("git"), anchor.clone(), &policy(), now, UNIX);
        sessions.revoke(&"git");
        assert!(!sessions.covers(&scope("git"), &lineage(&[3]), &policy(), now, UNIX));

        let off = KeyPolicy { sign_session: Duration::ZERO, ..policy() };
        sessions.grant(scope("git"), anchor, &off, now, UNIX);
        assert!(sessions.in_force(now, UNIX, |_, _| true).is_empty(), "(zero): expected none");
    }
}
