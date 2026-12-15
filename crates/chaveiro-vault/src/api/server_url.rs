// SPDX-License-Identifier: GPL-3.0-or-later

//! The base URL of the server, checked at the trust boundary.

use std::fmt;

use chaveiro_core::server_host::HostFault;
use chaveiro_core::server_url_shape::split_server_url;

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
        // One function takes the URL apart and checks it, for the configuration too: the
        // characters, the scheme (any case, kept in lower case), the query and fragment, the
        // credentials, the host (no `%` or `\`, no IPv4 shorthand such as `127.1`, no text
        // after an IPv6 literal) and plain http for a loopback host as written only.
        let shape = split_server_url(text).map_err(|fault| invalid(fault.expected()))?;
        // An internationalized name is reached by its ASCII form (`xn--…`), the form the
        // dialogs show: the base keeps that form, so every request sees the name the
        // resolver looks up.
        if !shape.host.is_ascii() {
            let ascii = chaveiro_core::source_words::ascii_host(shape.host)
                .ok_or(invalid(HostFault::NotAHost.expected()))?;
            // The host opens the authority, right after `<scheme>://`.
            let scheme = shape.scheme.as_str();
            let after_host =
                shape.base.get(scheme.len() + 3 + shape.host.len()..).unwrap_or_default();
            let rebuilt = format!("{scheme}://{ascii}{after_host}");
            // The same checks on the ASCII form, reported against what was written.
            return Self::parse(&rebuilt).map_err(|error| match error {
                ApiError::InvalidServerUrl { reason, .. } => invalid(reason),
                other => other,
            });
        }
        Ok(Self { base: shape.base })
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
    use chaveiro_core::server_host;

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
            // The scheme is read without regard to case and kept in lower case.
            ("HTTPS://vault.example.com", "https://vault.example.com"),
            ("Https://vault.example.com:8443/Base/", "https://vault.example.com:8443/Base"),
            ("HTTP://localhost:8222", "http://localhost:8222"),
            ("HTTPS://B\u{fc}cher.example", "https://xn--bcher-kva.example"),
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
            ("https://vault\u{ff20}evil.example", HostFault::NotAHost.expected()),
            // Checked on the ASCII form: fullwidth digits are digits, a leading zero
            // included.
            ("http://\u{ff10}127.0.0.1", "IPv4 octets without leading zeros"),
            ("http://v\u{430}ult.example.com", "https (http only for a loopback host)"),
            // A fullwidth `ｌ` makes `localhost` in ASCII; http is for the one as written.
            ("http://\u{ff4c}ocalhost", "https (http only for a loopback host)"),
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
        // Names that look like numbers without being addresses, and a trailing dot.
        "vault.example.com.",
        "0x7f.example",
        "1a",
        "localhost",
        "0.0.0.0",
        "255.255.255.255",
    ];

    /// Hosts a URL parser or a resolver reads as another address than the one written, or
    /// that no URL host can hold (issue #341). None may reach a dialog or a connection.
    /// Written without control characters, so a TOML file can carry each one.
    const REFUSED_HOSTS: &[&str] = &[
        // Every spelling of 127.0.0.1 besides the dotted quad.
        "2130706433",
        "0x7f000001",
        "0X7F000001",
        "0x7f.1",
        "0x7f.0.1",
        "0x7f.0x0.0x0.0x1",
        "127.1",
        "127.0.1",
        "017700000001",
        "0177.0.0.1",
        "127.0.0.01",
        // Trailing dot, out-of-range and over-long parts, fewer than four parts.
        "127.0.0.1.",
        "256.0.0.1",
        "1.2.3.256",
        "1.2.3.4.5",
        "4294967296",
        "0xffffffffff",
        "1.2.3",
        "10.1",
        "vault.example.123",
        // Fullwidth digits and an ideographic full stop reach the ASCII form too.
        "\u{ff11}\u{ff12}\u{ff17}\u{3002}1",
        "\u{ff12}\u{ff11}\u{ff13}\u{ff10}\u{ff17}\u{ff10}\u{ff16}\u{ff14}\u{ff13}\u{ff13}",
        // Characters no URL host holds.
        "vault%2eexample.com",
        "%31%32%37.0.0.1",
        "vault.example.com\\evil",
        "vault\\.example.com",
        "vault<.example.com",
        "vault|.example.com",
        "vault^.example.com",
        "vault\u{ff20}evil.example",
        // An IPv6 literal with text after its `]`, one that holds no IPv6 address, and a
        // zone id.
        "[::1]evil.example",
        "[::1]x",
        "[::1",
        "[evil.example]",
        "[]",
        "[fe80::1%25eth0]",
        "[fe80::1%eth0]",
    ];

    /// What `ureq`'s URI parser (`http::Uri`) does with the IPv6 forms refused here, kept so
    /// the reason to refuse them stays checked: it drops text after the `]` and reads the
    /// literal alone as the host, so `http://[::1]evil.example` would connect to loopback
    /// while a parser that reads the whole authority sees another name. A zone id it keeps
    /// in the host, and nothing here shows the connector resolves one, so it is refused.
    #[test]
    fn ureq_drops_text_after_a_bracket_so_it_is_refused_here() {
        for (url, host) in [
            ("http://[::1]evil.example/api", "[::1]"),
            ("http://[::1]x:8222/api", "[::1]"),
            ("http://[fe80::1%25eth0]/api", "[fe80::1%25eth0]"),
        ] {
            let uri: ureq::http::Uri = url.parse().unwrap_or_else(|error| {
                panic!("(url {url:?}): expected ureq to parse it | received: {error}")
            });
            assert_eq!(uri.host(), Some(host), "(url {url:?}): expected the host ureq reads");
            assert!(
                ServerUrl::parse(&url.replace("/api", "")).is_err(),
                "(url {url:?}): expected the client to refuse it | received: taken"
            );
        }
    }

    /// Issue #341: every shorthand and every host a URL cannot hold is refused with the
    /// reason that names it, for https and for http, and `http://127.1` is refused as a
    /// shorthand, not for being a host that is not loopback.
    #[test]
    fn a_host_read_another_way_than_written_is_refused() {
        for host in REFUSED_HOSTS {
            let fault = server_host::host_fault(host)
                .unwrap_or_else(|| panic!("(host {host:?}): expected a fault | received: none"));
            for scheme in ["https", "http"] {
                let text = format!("{scheme}://{host}");
                for suffix in ["", ":8443", "/vw"] {
                    let text = format!("{text}{suffix}");
                    let error = ServerUrl::parse(&text).expect_err(&format!(
                        "(server {text:?}): expected a refusal | received: taken"
                    ));
                    assert_eq!(
                        error.to_string(),
                        format!("(server URL): expected {} | received: {text:?}", fault.expected()),
                        "(server {text:?})"
                    );
                }
            }
        }
        assert_eq!(
            ServerUrl::parse("http://127.1").unwrap_err().to_string(),
            "(server URL): expected an IPv4 address of four decimal parts a.b.c.d (no shorthand, \
             hex or trailing dot) | received: \"http://127.1\""
        );
    }

    /// Issue #341: the configuration check and this one give the same verdict for every
    /// host, so the reload approval never shows a server the client then refuses, or the
    /// other way round.
    #[test]
    fn the_configuration_and_the_client_agree_on_every_host() {
        use chaveiro_core::config::Config;
        let mut hosts: Vec<&str> = TRICKY_HOSTS.iter().chain(REFUSED_HOSTS).copied().collect();
        hosts.extend([
            "LOCALHOST",
            "127.0.0.2",
            "127.255.255.254",
            "128.0.0.1",
            "localhost.example",
        ]);
        for host in hosts {
            for scheme in ["https", "http"] {
                let server = format!("{scheme}://{host}:8222/vw");
                let in_file = format!("[vault]\nserver = '{server}'\n").parse::<Config>().is_ok();
                let in_client = ServerUrl::parse(&server).is_ok();
                assert_eq!(
                    in_file, in_client,
                    "(server {server:?}): expected one verdict | received: the file {in_file}, \
                     the client {in_client}"
                );
            }
        }
    }

    /// Review of #339, P1-b, and #341: the host a dialog shows is the host the connection
    /// reaches, for every host the connection takes, and the host `ureq` parses out of the
    /// URL it is given is that host too.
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
            // What the transport hands to `ureq`: its URI parser must find the shown host.
            let uri: ureq::http::Uri = url
                .join("/api/sync")
                .parse()
                .unwrap_or_else(|error| panic!("(host {host:?}): expected a URI | {error}"));
            assert_eq!(
                uri.host().map(str::to_ascii_lowercase),
                Some(reached),
                "(host {host:?}): expected ureq to take the shown host"
            );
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

    /// Issue #353: the configuration and the client give one verdict for the scheme's case,
    /// the query and fragment, and the whitespace of a server URL, and store the same text.
    /// A mixed-case host is in the table too: both take `localhost` in any case for http.
    #[test]
    fn the_configuration_and_the_client_agree_on_scheme_query_and_whitespace() {
        use chaveiro_core::config::Config;
        let servers = [
            "https://vault.example.com",
            "HTTPS://vault.example.com",
            "Https://vault.example.com:8443/vw/",
            "http://localhost:8222",
            "HTTP://localhost:8222",
            "hTTp://127.0.0.1",
            "http://LOCALHOST",
            "HTTP://LocalHost:8222/vw",
            "http://LOCALHOST.example.com",
            "http://vault.example.com",
            "HTTP://vault.example.com",
            "ftp://vault.example.com",
            "FTP://localhost",
            "vault.example.com",
            "https://",
            "https://vault.example.com?x",
            "https://vault.example.com/?x=1",
            "HTTPS://vault.example.com/?x=1",
            "https://vault.example.com#x",
            "https://vault.example.com/p#x",
            "http://localhost/?x",
            "https://vault.example.com/a b",
            "https://vault.example.com ",
            " https://vault.example.com",
            "https://vault.example.com/a\u{a0}b",
            "HTTPS://vault.example.com/a b",
        ];
        let mut taken = 0;
        for server in servers {
            let in_file = format!("[vault]\nserver = '{server}'\n").parse::<Config>();
            let in_client = ServerUrl::parse(server);
            assert_eq!(
                in_file.is_ok(),
                in_client.is_ok(),
                "(server {server:?}): expected one verdict | received: the file {:?}, the client {:?}",
                in_file.as_ref().err(),
                in_client.as_ref().err()
            );
            if let (Ok(config), Ok(url)) = (in_file, in_client) {
                taken += 1;
                let stored = config.vaults.first().map(|vault| vault.source.label());
                assert_eq!(
                    stored,
                    Some(url.as_str()),
                    "(server {server:?}): expected the file and the client to hold one text"
                );
                assert!(
                    url.as_str().starts_with("http"),
                    "(server {server:?}): expected a lower-case scheme | received: {url}"
                );
            }
        }
        assert_eq!(taken, 8, "(servers taken): expected 8 | received: {taken}");
    }
}
