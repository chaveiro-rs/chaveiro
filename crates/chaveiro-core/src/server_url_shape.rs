// SPDX-License-Identifier: GPL-3.0-or-later

//! The one place a server URL is taken apart and checked: the characters it may hold, its
//! scheme, the query and fragment it may not carry, its credentials, its host (through
//! [`crate::server_host`]) and the rule that plain `http` is for a loopback host.
//!
//! The configuration check and the vault client's URL check both call [`split_server_url`],
//! so a server the file loads under is one the client takes, whatever the case of its
//! scheme or the characters around its path, and neither parses the URL a second way.

use crate::server_host::{HostFault, authority_host, host_fault, is_loopback_host};

/// The schemes a server URL may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerScheme {
    /// `https`.
    Https,
    /// `http`: for a loopback host only.
    Http,
}

impl ServerScheme {
    /// The scheme in lower case, as it is stored and shown.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// Why a server URL is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerUrlFault {
    /// Whitespace or a control character anywhere in the text.
    Whitespace,
    /// No `://`.
    NoScheme,
    /// A `?` or `#`.
    QueryOrFragment,
    /// A scheme other than `http` and `https`.
    UnsupportedScheme,
    /// An `@` in the authority: parsers disagree on which one ends the credentials, and
    /// that is how `http://localhost@evil.example` passes a loopback check.
    Credentials,
    /// Nothing between `://` and the first `/` or `:`.
    EmptyHost,
    /// A host that is not one, or an IPv4 or IPv6 address written so parsers read it
    /// differently.
    Host(HostFault),
    /// Plain `http` for a host that is not loopback as written.
    HttpNeedsLoopback,
}

impl ServerUrlFault {
    /// What a server URL needs, for an error of the form `(what): expected X | received: Y`.
    #[must_use]
    pub const fn expected(self) -> &'static str {
        match self {
            Self::Whitespace => "no spaces or control characters",
            Self::NoScheme => "a scheme",
            Self::QueryOrFragment => "no query or fragment",
            Self::UnsupportedScheme => "an https:// URL",
            Self::Credentials => "no credentials in the URL",
            Self::EmptyHost => "a host",
            Self::Host(fault) => fault.expected(),
            Self::HttpNeedsLoopback => "https (http only for a loopback host)",
        }
    }
}

/// A server URL that passed every check, split into what the callers use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrlShape<'a> {
    /// The scheme, read without regard to case.
    pub scheme: ServerScheme,
    /// The text between `://` and the first `/`: `host[:port]`.
    pub authority: &'a str,
    /// The host as written, without its port; an IPv6 literal keeps its brackets.
    pub host: &'a str,
    /// The URL with its scheme in lower case and no trailing slash.
    pub base: String,
}

/// Splits `text` into scheme, authority, host and base, or says why it is no server URL.
/// The scheme is read case-insensitively (RFC 3986 section 3.1) and kept in lower case;
/// trailing slashes are dropped.
///
/// # Errors
/// A [`ServerUrlFault`] naming the first thing wrong, in the order of its variants.
pub fn split_server_url(text: &str) -> Result<ServerUrlShape<'_>, ServerUrlFault> {
    if text.chars().any(|character| character.is_whitespace() || character.is_control()) {
        return Err(ServerUrlFault::Whitespace);
    }
    let (scheme, rest) = text.split_once("://").ok_or(ServerUrlFault::NoScheme)?;
    let rest = rest.trim_end_matches('/');
    if rest.contains(['?', '#']) {
        return Err(ServerUrlFault::QueryOrFragment);
    }
    let scheme = if scheme.eq_ignore_ascii_case("https") {
        ServerScheme::Https
    } else if scheme.eq_ignore_ascii_case("http") {
        ServerScheme::Http
    } else {
        return Err(ServerUrlFault::UnsupportedScheme);
    };
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.contains('@') {
        return Err(ServerUrlFault::Credentials);
    }
    let host = authority_host(authority).map_err(ServerUrlFault::Host)?;
    if host.is_empty() {
        return Err(ServerUrlFault::EmptyHost);
    }
    if let Some(fault) = host_fault(host) {
        return Err(ServerUrlFault::Host(fault));
    }
    if scheme == ServerScheme::Http && !is_loopback_host(host) {
        return Err(ServerUrlFault::HttpNeedsLoopback);
    }
    Ok(ServerUrlShape { scheme, authority, host, base: format!("{}://{rest}", scheme.as_str()) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scheme_is_read_without_case_and_stored_in_lower_case() {
        for (text, scheme, base) in [
            ("https://vault.example.com", ServerScheme::Https, "https://vault.example.com"),
            ("HTTPS://vault.example.com", ServerScheme::Https, "https://vault.example.com"),
            (
                "Https://Vault.Example.com:8443/Base/",
                ServerScheme::Https,
                "https://Vault.Example.com:8443/Base",
            ),
            ("HtTp://localhost:8222//", ServerScheme::Http, "http://localhost:8222"),
            ("HTTP://LOCALHOST:8222", ServerScheme::Http, "http://LOCALHOST:8222"),
        ] {
            let shape = split_server_url(text)
                .unwrap_or_else(|fault| panic!("(server {text:?}): expected a shape | {fault:?}"));
            assert_eq!(shape.scheme, scheme, "(server {text:?})");
            assert_eq!(shape.base, base, "(server {text:?})");
        }
    }

    #[test]
    fn the_authority_and_the_host_are_split_once() {
        for (text, authority, host) in [
            ("https://vault.example.com:8443/a/b", "vault.example.com:8443", "vault.example.com"),
            ("https://vault.example.com", "vault.example.com", "vault.example.com"),
            ("https://[::1]:8222", "[::1]:8222", "[::1]"),
            ("http://127.0.0.1:8222/vw", "127.0.0.1:8222", "127.0.0.1"),
        ] {
            let shape = split_server_url(text).unwrap();
            assert_eq!((shape.authority, shape.host), (authority, host), "(server {text:?})");
        }
    }

    #[test]
    fn a_url_with_no_shape_is_refused_with_the_reason() {
        let host = ServerUrlFault::Host;
        for (text, fault) in [
            ("https://vault.example.com ", ServerUrlFault::Whitespace),
            (" https://vault.example.com", ServerUrlFault::Whitespace),
            ("https://vault.example.com/a b", ServerUrlFault::Whitespace),
            ("https://vault.example.com/a\tb", ServerUrlFault::Whitespace),
            ("https://vault.example.com\n", ServerUrlFault::Whitespace),
            ("https://vault.example.com\u{a0}", ServerUrlFault::Whitespace),
            ("vault.example.com", ServerUrlFault::NoScheme),
            ("https:/vault.example.com", ServerUrlFault::NoScheme),
            ("https://vault.example.com?x=1", ServerUrlFault::QueryOrFragment),
            ("https://vault.example.com/?x", ServerUrlFault::QueryOrFragment),
            ("https://vault.example.com/p#x", ServerUrlFault::QueryOrFragment),
            ("https://vault.example.com#", ServerUrlFault::QueryOrFragment),
            ("ftp://vault.example.com", ServerUrlFault::UnsupportedScheme),
            ("httpss://vault.example.com", ServerUrlFault::UnsupportedScheme),
            ("://vault.example.com", ServerUrlFault::UnsupportedScheme),
            ("http://localhost@evil.example", ServerUrlFault::Credentials),
            ("https://user:pw@vault.example.com", ServerUrlFault::Credentials),
            ("https://", ServerUrlFault::EmptyHost),
            ("https://:8443", ServerUrlFault::EmptyHost),
            ("http://vault.example.com", ServerUrlFault::HttpNeedsLoopback),
            ("HTTP://127.0.0.1.evil.example", ServerUrlFault::HttpNeedsLoopback),
            ("http://\u{ff4c}ocalhost", ServerUrlFault::HttpNeedsLoopback),
            ("http://127.1", host(HostFault::NumericShorthand)),
            ("https://2130706433", host(HostFault::NumericShorthand)),
            ("https://127.0.0.01", host(HostFault::LeadingZero)),
            ("https://vault%2eexample.com", host(HostFault::NotAHost)),
            ("http://[::1]evil.example", host(HostFault::BadIpv6Literal)),
        ] {
            assert_eq!(
                split_server_url(text),
                Err(fault),
                "(server {text:?}): expected a refusal for {}",
                fault.expected()
            );
        }
    }

    #[test]
    fn every_fault_says_what_a_url_needs() {
        let faults = [
            ServerUrlFault::Whitespace,
            ServerUrlFault::NoScheme,
            ServerUrlFault::QueryOrFragment,
            ServerUrlFault::UnsupportedScheme,
            ServerUrlFault::Credentials,
            ServerUrlFault::EmptyHost,
            ServerUrlFault::HttpNeedsLoopback,
            ServerUrlFault::Host(HostFault::NotAHost),
        ];
        for (index, fault) in faults.iter().enumerate() {
            for other in &faults[index + 1..] {
                assert_ne!(fault.expected(), other.expected(), "({fault:?} and {other:?})");
            }
        }
    }
}
