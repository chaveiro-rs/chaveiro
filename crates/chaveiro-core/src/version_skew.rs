// SPDX-License-Identifier: GPL-3.0-or-later

//! How far apart the agent on Windows and the listener inside WSL may be.
//!
//! The two are installed apart: an update replaces the agent, and the listener in each
//! distribution is replaced by hand or by that distribution's package. For a while one of
//! them is older. A *release* is the `major.minor` of a version and the patch never matters:
//! a patch release changes no protocol. Two versions are
//!
//! - [`Compatibility::Same`] when all three numbers are equal;
//! - [`Compatibility::Compatible`] when they share a major and differ by a patch or by one
//!   minor, in either direction: one release older or newer still works;
//! - [`Compatibility::TooFar`] otherwise: two or more minors apart, or another major.
//!
//! Before 1.0 the rule is the same: `0.3` and `0.4` are adjacent, `0.3` and `0.5` are not.
//! That is the stricter reading, since a 0.x release may change anything. Across a major
//! the minor starts over, so nobody can say which releases are adjacent and nothing is
//! tolerated. A pre-release or build suffix (`0.4.0-beta.1`, `0.4.0+abc`) does not count
//! for the distance, but it does for being the same: [`judge_listener`] calls the same
//! numbers with another suffix compatible, so a status shows that the builds differ.

use std::fmt;

/// A version as three numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    major: u64,
    minor: u64,
    patch: u64,
}

impl Release {
    /// Reads `major.minor.patch`, with an optional `-pre-release` or `+build` suffix that is
    /// dropped. `None` for anything else: a missing number, a sign, a space.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let numbers = text.split(['-', '+']).next()?;
        let mut parts = numbers.split('.');
        let major = number(parts.next()?)?;
        let minor = number(parts.next()?)?;
        let patch = number(parts.next()?)?;
        parts.next().is_none().then_some(Self { major, minor, patch })
    }

    /// How a peer at `other` stands to this version.
    #[must_use]
    pub fn compatibility_with(self, other: Self) -> Compatibility {
        if self == other {
            Compatibility::Same
        } else if self.major == other.major && self.minor.abs_diff(other.minor) <= 1 {
            Compatibility::Compatible
        } else {
            Compatibility::TooFar
        }
    }

    /// Whether this is an older release than `other`, for saying which side to update.
    #[must_use]
    pub fn is_older_than(self, other: Self) -> bool {
        (self.major, self.minor, self.patch) < (other.major, other.minor, other.patch)
    }
}

/// Digits only: `str::parse` would take a leading `+`.
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Whether two versions can work together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compatibility {
    /// The same version.
    Same,
    /// Different, but within one release: they work together.
    Compatible,
    /// Two or more releases apart, or another major: they do not.
    TooFar,
}

/// What the agent makes of a listener's version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerVersion {
    /// The listener reported a version, and how it stands to the agent's.
    Reported(Compatibility),
    /// The listener reported none, or one this build cannot read: an older program than the
    /// field, which is served.
    Unknown,
}

/// How the listener of `listener` stands to the agent of `agent`.
///
/// [`Compatibility::Same`] needs the two strings equal: the same numbers with another suffix
/// (`0.4.2-beta.1` against `0.4.2`) are different builds, so they are
/// [`Compatibility::Compatible`] and `chaveiro status` shows the difference. The suffix never
/// makes versions further apart than their numbers do.
///
/// An `agent` that is not a version, which a build never has, counts as unknown too: this
/// check refuses a connection only when it can name both versions.
#[must_use]
pub fn judge_listener(agent: &str, listener: Option<&str>) -> ListenerVersion {
    match (Release::parse(agent), listener.and_then(Release::parse)) {
        (Some(agent_release), Some(listener_release)) => {
            let judged = match agent_release.compatibility_with(listener_release) {
                Compatibility::Same if listener != Some(agent) => Compatibility::Compatible,
                other => other,
            };
            ListenerVersion::Reported(judged)
        }
        _ => ListenerVersion::Unknown,
    }
}

/// The sentence that refuses a listener `listener` apart from the agent `agent`, naming both
/// and the one to update.
#[must_use]
pub fn too_far_message(agent: &str, listener: &str) -> String {
    let update = match (Release::parse(agent), Release::parse(listener)) {
        (Some(agent), Some(listener)) if listener.is_older_than(agent) => {
            "update chaveiro-wsl inside WSL"
        }
        _ => "update chaveiro-agent on Windows",
    };
    format!(
        "(wsl listener version): expected the agent's release {agent} or one next to it | \
         received: chaveiro-wsl {listener}; {update}"
    )
}

impl fmt::Display for Compatibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Same => "the same version",
            Self::Compatible => "within one release",
            Self::TooFar => "more than one release apart",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(text: &str) -> Release {
        Release::parse(text).unwrap_or_else(|| {
            panic!("(test version): expected major.minor.patch | received: {text:?}")
        })
    }

    fn between(a: &str, b: &str) -> Compatibility {
        release(a).compatibility_with(release(b))
    }

    #[test]
    fn equal_versions_are_the_same() {
        assert_eq!(between("0.4.2", "0.4.2"), Compatibility::Same);
        assert_eq!(between("1.0.0", "1.0.0"), Compatibility::Same);
    }

    #[test]
    fn a_patch_apart_works_in_both_directions() {
        assert_eq!(between("0.4.0", "0.4.7"), Compatibility::Compatible);
        assert_eq!(between("0.4.7", "0.4.0"), Compatibility::Compatible);
        assert_eq!(between("2.1.9", "2.1.0"), Compatibility::Compatible);
    }

    #[test]
    fn one_minor_apart_works_in_both_directions_before_and_after_1_0() {
        for (older, newer) in [("0.3.5", "0.4.0"), ("1.2.0", "1.3.9"), ("0.0.1", "0.1.0")] {
            assert_eq!(between(older, newer), Compatibility::Compatible, "{older} / {newer}");
            assert_eq!(between(newer, older), Compatibility::Compatible, "{newer} / {older}");
        }
    }

    #[test]
    fn two_minors_apart_is_too_far_in_both_directions() {
        for (older, newer) in [("0.3.0", "0.5.0"), ("1.2.9", "1.4.0"), ("0.1.0", "0.9.0")] {
            assert_eq!(between(older, newer), Compatibility::TooFar, "{older} / {newer}");
            assert_eq!(between(newer, older), Compatibility::TooFar, "{newer} / {older}");
        }
    }

    #[test]
    fn another_major_is_too_far_even_when_the_minors_touch() {
        assert_eq!(between("0.9.0", "1.0.0"), Compatibility::TooFar);
        assert_eq!(between("1.0.0", "0.9.0"), Compatibility::TooFar);
        assert_eq!(between("1.0.0", "2.1.0"), Compatibility::TooFar);
    }

    #[test]
    fn suffixes_are_ignored_and_malformed_versions_are_not_versions() {
        assert_eq!(between("0.4.0-beta.1", "0.4.0"), Compatibility::Same);
        assert_eq!(between("0.4.0+abc", "0.5.1"), Compatibility::Compatible);
        for text in ["", "0.4", "0.4.x", "0.4.0.1", "v0.4.0", "+1.0.0", "-1.0.0", "1. 0.0", "1..0"]
        {
            assert_eq!(Release::parse(text), None, "(parse {text:?}): expected none");
        }
        assert_eq!(Release::parse("99999999999999999999.0.0"), None, "(overflow)");
    }

    #[test]
    fn the_older_side_is_the_one_to_update() {
        let message = too_far_message("0.5.0", "0.3.2");
        assert_eq!(
            message,
            "(wsl listener version): expected the agent's release 0.5.0 or one next to it | \
             received: chaveiro-wsl 0.3.2; update chaveiro-wsl inside WSL"
        );
        let message = too_far_message("0.3.2", "0.5.0");
        assert!(message.ends_with("update chaveiro-agent on Windows"), "received: {message}");
        assert!(message.contains("0.3.2") && message.contains("0.5.0"), "received: {message}");
    }

    #[test]
    fn a_listener_without_a_readable_version_is_unknown() {
        assert_eq!(judge_listener("0.4.0", None), ListenerVersion::Unknown);
        assert_eq!(judge_listener("0.4.0", Some("latest")), ListenerVersion::Unknown);
        assert_eq!(judge_listener("dev", Some("0.4.0")), ListenerVersion::Unknown);
        // Same numbers, another suffix: not the same build, and no further apart.
        for (agent, listener) in
            [("0.4.2", "0.4.2-anything"), ("0.4.2-beta.1", "0.4.2"), ("0.4.2", "0.4.2+abc")]
        {
            assert_eq!(
                judge_listener(agent, Some(listener)),
                ListenerVersion::Reported(Compatibility::Compatible),
                "(agent {agent}, listener {listener})"
            );
        }
        assert_eq!(
            judge_listener("0.4.2-beta.1", Some("0.4.2-beta.1")),
            ListenerVersion::Reported(Compatibility::Same)
        );
        assert_eq!(
            judge_listener("0.4.0", Some("0.5.0")),
            ListenerVersion::Reported(Compatibility::Compatible)
        );
        assert_eq!(
            judge_listener("0.4.0", Some("0.6.0")),
            ListenerVersion::Reported(Compatibility::TooFar)
        );
    }
}
