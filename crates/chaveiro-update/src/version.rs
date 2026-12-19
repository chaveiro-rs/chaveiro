// SPDX-License-Identifier: GPL-3.0-or-later

//! Semantic versions, as `update_manifest.py` writes and orders them: `major.minor.patch`,
//! with an optional pre-release suffix (`0.2.0-beta.1`) that sorts before the release.
//! Build metadata (`+...`) is not used by releases and is refused, so a manifest cannot
//! offer two versions that compare equal.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

/// The longest version text accepted. Releases are a few characters long; the bound only
/// keeps a hostile string from being parsed at length.
const LONGEST_VERSION: usize = 64;

/// One dot-separated identifier of a pre-release suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Identifier {
    Numeric(u64),
    Text(String),
}

impl Ord for Identifier {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            // A number sorts before text, as semver says.
            (Self::Numeric(_), Self::Text(_)) => Ordering::Less,
            (Self::Text(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Text(a), Self::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Identifier {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A release version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    major: u64,
    minor: u64,
    patch: u64,
    pre_release: Vec<Identifier>,
    text: String,
}

impl Version {
    /// Whether this is a pre-release such as `0.2.0-beta.1`, which belongs to the beta
    /// channel.
    #[must_use]
    pub fn is_pre_release(&self) -> bool {
        !self.pre_release.is_empty()
    }

    /// The channel a release of this version is published on.
    #[must_use]
    pub fn channel(&self) -> crate::Channel {
        if self.is_pre_release() { crate::Channel::Beta } else { crate::Channel::Stable }
    }

    /// The version as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || {
            format!(
                "(version): expected a semantic version such as 0.2.0 or 0.2.0-beta.1 | \
                 received: {:?}",
                text.chars().take(LONGEST_VERSION).collect::<String>()
            )
        };
        if text.is_empty() || text.len() > LONGEST_VERSION {
            return Err(invalid());
        }
        let (numbers, pre_release) = match text.split_once('-') {
            Some((numbers, pre_release)) => (numbers, Some(pre_release)),
            None => (text, None),
        };
        let mut parts = numbers.split('.');
        let (Some(major), Some(minor), Some(patch), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        let number = |part: &str| numeric(part).ok_or_else(invalid);
        let pre_release = match pre_release {
            None => Vec::new(),
            Some(suffix) => suffix
                .split('.')
                .map(|part| identifier(part).ok_or_else(invalid))
                .collect::<Result<_, _>>()?,
        };
        Ok(Self {
            major: number(major)?,
            minor: number(minor)?,
            patch: number(patch)?,
            pre_release,
            text: text.to_owned(),
        })
    }
}

/// A number without a sign or a leading zero.
fn numeric(part: &str) -> Option<u64> {
    let plain = !part.is_empty()
        && part.bytes().all(|byte| byte.is_ascii_digit())
        && (part == "0" || !part.starts_with('0'));
    if plain { part.parse().ok() } else { None }
}

/// One identifier of a pre-release suffix: a number without a leading zero, or letters,
/// digits and hyphens with at least one that is not a digit.
fn identifier(part: &str) -> Option<Identifier> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-') {
        return None;
    }
    if part.bytes().all(|byte| byte.is_ascii_digit()) {
        return numeric(part).map(Identifier::Numeric);
    }
    Some(Identifier::Text(part.to_owned()))
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre_release.is_empty(), other.pre_release.is_empty()) {
                // A release outranks its own pre-releases.
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre_release.cmp(&other.pre_release),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &str) -> Version {
        text.parse().unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn versions_order_as_semver_does() {
        // The order of the semver.org specification, lowest first.
        let ascending = [
            "0.1.0",
            "0.2.0-alpha",
            "0.2.0-alpha.1",
            "0.2.0-alpha.beta",
            "0.2.0-beta",
            "0.2.0-beta.2",
            "0.2.0-beta.11",
            "0.2.0-rc.1",
            "0.2.0",
            "0.2.1",
            "0.10.0",
            "1.0.0",
        ];
        for (index, lower) in ascending.iter().enumerate() {
            for higher in ascending.iter().skip(index + 1) {
                assert!(
                    version(lower) < version(higher),
                    "(order): expected {lower} < {higher} | received: not lower"
                );
            }
        }
        assert_eq!(version("0.2.0").cmp(&version("0.2.0")), Ordering::Equal);
    }

    #[test]
    fn a_pre_release_belongs_to_the_beta_channel() {
        assert_eq!(version("0.2.0-beta.1").channel(), crate::Channel::Beta);
        assert_eq!(version("0.2.0").channel(), crate::Channel::Stable);
    }

    #[test]
    fn text_that_is_not_a_plain_version_is_refused() {
        for text in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.3-",
            "1.2.3-01",
            "1.2.3-a..b",
            "1.2.3+build",
            "1.2.3-beta+build",
            "v1.2.3",
            "1.2.-3",
            "1.2.3 ",
            "99999999999999999999.0.0",
            "１.2.3",
        ] {
            let error = text.parse::<Version>().unwrap_err();
            assert!(
                error.starts_with("(version): expected a semantic version"),
                "(version {text:?}): expected a refusal naming the shape | received: {error}"
            );
        }
        let long = format!("1.2.3-{}", "a".repeat(100));
        assert!(long.parse::<Version>().is_err(), "(long version): expected a refusal");
    }

    #[test]
    fn a_version_displays_as_it_was_written() {
        assert_eq!(version("0.2.0-beta.1").to_string(), "0.2.0-beta.1");
        assert_eq!(version("0.2.0-beta.1").as_str(), "0.2.0-beta.1");
    }
}
