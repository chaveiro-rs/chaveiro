// SPDX-License-Identifier: GPL-3.0-or-later

//! The base URL of the server, checked at the trust boundary.

use std::fmt;

use super::ApiError;

/// A validated server base URL: `https://host[:port][/path]`, or `http://` for a loopback
/// host only. No credentials, query or fragment; no trailing slash. An internationalized
/// host name is kept in its ASCII form (`xn--…`).
///
/// The configuration layer validates the user's value too. This check is repeated here
/// because this is where the master password hash leaves the process.
#[derive(Clone, PartialEq, Eq)]
pub struct ServerUrl {
    base: String,
}

impl ServerUrl {
    /// Checks `text` and strips trailing slashes.
    ///
    /// # Errors
    /// [`ApiError::InvalidServerUrl`] naming what is wrong.
    pub fn parse(text: &str) -> Result<Self, ApiError> {
        let invalid = |reason: &'static str| ApiError::InvalidServerUrl {
            reason,
            received: text.chars().take(200).collect(),
        };
        if text.chars().any(|character| character.is_whitespace() || character.is_control()) {
            return Err(invalid("no spaces or control characters"));
        }
        let (scheme, rest) = text.split_once("://").ok_or(invalid("a scheme"))?;
        let rest = rest.trim_end_matches('/');
        let trimmed = text.get(..scheme.len() + 3 + rest.len()).unwrap_or(text);
        if rest.contains(['?', '#']) {
            return Err(invalid("no query or fragment"));
        }
        let authority = rest.split('/').next().unwrap_or_default();
        // Parsers disagree on which `@` ends the credentials; that disagreement is how
        // `http://localhost@evil.example` passes a loopback check, so any `@` is refused.
        if authority.contains('@') {
            return Err(invalid("no credentials in the URL"));
        }
        let host = if authority.starts_with('[') {
            authority.split_inclusive(']').next().unwrap_or_default()
        } else {
            authority.split(':').next().unwrap_or_default()
        };
        if host.is_empty() {
            return Err(invalid("a host"));
        }
        // An internationalized name is reached by its ASCII form (`xn--…`), the form the
        // dialogs show: the base keeps that form, so every check below and every request
        // sees the name the resolver looks up.
        if !host.is_ascii() {
            let ascii = chaveiro_core::source_words::ascii_host(host)
                .ok_or(invalid("a host name with an ASCII form"))?;
            // The host opens the authority, right after `<scheme>://`.
            let after_host = trimmed.get(scheme.len() + 3 + host.len()..).unwrap_or_default();
            let rebuilt = format!("{scheme}://{ascii}{after_host}");
            // The same checks on the ASCII form, reported against what was written.
            return Self::parse(&rebuilt).map_err(|error| match error {
                ApiError::InvalidServerUrl { reason, .. } => invalid(reason),
                other => other,
            });
        }
        // `127.0.0.01` reads as loopback here but not to `IpAddr`, and some resolvers
        // read a leading zero as octal. Refused, so every parser sees the same address.
        if has_leading_zero_octet(host) {
            return Err(invalid("IPv4 octets without leading zeros"));
        }
        let is_loopback = matches!(host.to_ascii_lowercase().as_str(), "localhost" | "[::1]")
            || host.starts_with("127.")
                && host.split('.').count() == 4
                && host.split('.').all(|part| part.parse::<u8>().is_ok());
        match scheme.to_ascii_lowercase().as_str() {
            "https" => {}
            "http" if is_loopback => {}
            "http" => return Err(invalid("https (http only for a loopback host)")),
            _ => return Err(invalid("an https:// URL")),
        }
        Ok(Self { base: trimmed.to_owned() })
    }

    /// The URL as text, without a trailing slash.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.base
    }

    /// The URL of `path` (which starts with `/`) under the base.
    pub(crate) fn join(&self, path: &str) -> String {
        let mut url = String::with_capacity(self.base.len() + path.len());
        url.push_str(&self.base);
        url.push_str(path);
        url
    }

    /// The host (with port) the base URL points at, to tell a redirect to another host.
    pub(crate) fn authority(&self) -> &str {
        self.base
            .split_once("://")
            .map_or("", |(_, rest)| rest.split('/').next().unwrap_or_default())
    }
}

/// True when `host` is all digits and dots, with some part longer than one digit that
/// starts with `0`.
fn has_leading_zero_octet(host: &str) -> bool {
    let mut parts = host.split('.');
    parts.clone().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && parts.any(|part| part.len() > 1 && part.starts_with('0'))
}

impl fmt::Debug for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerUrl({})", self.base)
    }
}

impl fmt::Display for ServerUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.base)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_https_and_loopback_http() {
        for (input, expected) in [
            ("https://vault.example.com", "https://vault.example.com"),
            ("https://vault.example.com:8443/base/", "https://vault.example.com:8443/base"),
            ("http://localhost:8222", "http://localhost:8222"),
            ("http://127.0.0.1:8222/", "http://127.0.0.1:8222"),
            ("http://[::1]:8222", "http://[::1]:8222"),
            // An internationalized name is reached by its ASCII form; a Cyrillic `а`
            // (U+0430) is not a Latin `a`.
            ("https://B\u{fc}cher.example:8443/vw/", "https://xn--bcher-kva.example:8443/vw"),
            ("https://v\u{430}ult.example.com", "https://xn--vult-53d.example.com"),
        ] {
            let url = ServerUrl::parse(input).unwrap();
            assert_eq!(url.as_str(), expected, "input {input}");
            assert_eq!(url.to_string(), expected);
        }
        let url = ServerUrl::parse("https://vault.example.com:8443/base").unwrap();
        assert_eq!(url.join("/api/sync"), "https://vault.example.com:8443/base/api/sync");
        assert_eq!(url.authority(), "vault.example.com:8443");
        assert_eq!(format!("{url:?}"), "ServerUrl(https://vault.example.com:8443/base)");
    }

    #[test]
    fn refuses_what_could_leak_the_password_hash() {
        let cases = [
            ("http://vault.example.com", "https (http only for a loopback host)"),
            ("http://localhost@evil.example", "no credentials in the URL"),
            ("https://user:pw@vault.example.com", "no credentials in the URL"),
            ("ftp://vault.example.com", "an https:// URL"),
            ("vault.example.com", "a scheme"),
            ("https://", "a host"),
            ("https://vault.example.com/?x=1", "no query or fragment"),
            ("https://vault.example.com /", "no spaces or control characters"),
            ("http://127.0.0.1.evil.example", "https (http only for a loopback host)"),
            ("http://127.evil.example.com", "https (http only for a loopback host)"),
            ("http://127.0.0.01", "IPv4 octets without leading zeros"),
            ("http://127.000.000.001:8222", "IPv4 octets without leading zeros"),
            ("https://010.0.0.1", "IPv4 octets without leading zeros"),
            ("https://vault\u{ff20}evil.example", "a host name with an ASCII form"),
            // Checked on the ASCII form: fullwidth digits are digits, a leading zero
            // included.
            ("http://\u{ff10}127.0.0.1", "IPv4 octets without leading zeros"),
            ("http://v\u{430}ult.example.com", "https (http only for a loopback host)"),
        ];
        for (input, reason) in cases {
            let error = ServerUrl::parse(input).unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("(server URL): expected {reason} | received: {input:?}"),
                "input {input}"
            );
        }
    }

    /// Hosts whose shown form and connected form could part: joiners the IDN mapping keeps,
    /// characters it maps or drops, and look-alikes.
    const TRICKY_HOSTS: &[&str] = &[
        "Vault.Example.com",
        "v\u{430}ult.example.com",
        "B\u{fc}cher.example",
        // Devanagari with a zero-width joiner after the virama, and Persian with a
        // zero-width non-joiner: valid joiners, kept by the mapping.
        "\u{915}\u{94d}\u{200d}\u{937}.example",
        "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}.example",
        // A joiner where none may be, a soft hyphen, a zero-width space and a word joiner.
        "vault\u{200d}.example.com",
        "vault\u{ad}.example.com",
        "va\u{200b}ult.example.com",
        "va\u{2060}ult.example.com",
        // Sharp s (kept, not turned into `ss`), fullwidth letters, an ideographic full stop.
        "fa\u{df}.example",
        "\u{ff36}ault.example.com",
        "vault.example\u{3002}com",
        "xn--vult-53d.example.com",
        "127.0.0.1",
        "[::1]",
        "[2001:DB8::1]",
    ];

    /// Review of #339, P1-b: the host a dialog shows is the host the connection reaches,
    /// for every host the connection takes.
    #[test]
    fn the_shown_host_is_the_host_reached() {
        use chaveiro_core::source_words::{Fit, server_words};
        let mut taken = 0;
        for host in TRICKY_HOSTS {
            let text = format!("https://{host}");
            let Ok(url) = ServerUrl::parse(&text) else { continue };
            taken += 1;
            // DNS names are compared without case; the base keeps an ASCII host as written.
            let reached = url.authority().to_ascii_lowercase();
            assert_eq!(
                server_words(&text, Fit::Whole),
                reached,
                "(host {host:?}): expected the shown host to be the one reached"
            );
            assert_eq!(server_words(&text, Fit::Cut), reached, "(host {host:?}, cut)");
        }
        assert!(taken >= 10, "(tricky hosts): expected most taken | received: {taken}");
    }

    /// Review of #339, P1-b: a joiner the mapping keeps changes the name reached, so it
    /// is not dropped from the name shown.
    #[test]
    fn a_kept_joiner_is_in_the_host_shown_and_reached() {
        use chaveiro_core::source_words::{Fit, server_words};
        for host in [TRICKY_HOSTS[3], TRICKY_HOSTS[4]] {
            let text = format!("https://{host}");
            let reached = ServerUrl::parse(&text)
                .unwrap_or_else(|error| panic!("(host {host:?}): expected taken | {error}"));
            let without = chaveiro_core::display_text::without_disguises(host);
            let dropped = ServerUrl::parse(&format!("https://{without}")).unwrap();
            assert_ne!(reached, dropped, "(host {host:?}): expected the joiner to count");
            assert_eq!(server_words(&text, Fit::Whole), reached.authority());
        }
    }

    #[test]
    fn leading_zero_octets_are_told_from_plain_zeros_and_names() {
        for host in ["127.0.0.01", "127.000.000.001", "00.1.2.3", "1.2.3.007"] {
            assert!(
                has_leading_zero_octet(host),
                "expected a leading zero | received: none in {host}"
            );
        }
        for host in ["127.0.0.1", "10.0.0.0", "0.0.0.0", "vault01.example", "01.example", "[::1]"] {
            assert!(
                !has_leading_zero_octet(host),
                "expected no leading zero | received: one in {host}"
            );
        }
    }
}
