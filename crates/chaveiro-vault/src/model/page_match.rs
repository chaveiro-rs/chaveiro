// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether a login belongs to the page a browser shows.
//!
//! The settings are those of the Bitwarden clients, and a URI without one matches by base
//! domain, as it does there. Where this differs, it refuses more:
//!
//! - Addresses are parsed the way a browser parses them and compared part by part.
//!   "Starts with" never crosses the end of the host or of a path segment, so
//!   `https://github.com` does not stand for `https://github.com.evil.example`.
//! - A page without encryption matches only a URI that says `http`. Pages of this machine
//!   are let off, since nobody is between them and the browser.
//! - A base domain is one the public suffix list knows. Any other host (an address, a name
//!   of the local network, a public suffix itself) has to be the same host and port.
//! - A regular expression with a look-around or a back-reference does not compile here, and
//!   matches nothing. The engine takes time linear in the pattern and the address, both of
//!   which are bounded: whoever shares an item wrote the pattern.

use std::fmt;

use regex_lite::RegexBuilder;
use url::{Host, Url};

use super::login::UriMatch;

/// The longest page address and the longest stored URI that are looked at.
const MAX_ADDRESS_BYTES: usize = 8 * 1024;
/// The longest regular expression that is compiled.
const MAX_PATTERN_BYTES: usize = 1024;
/// The longest page address a regular expression is tried on: the time it takes grows with
/// both.
const MAX_PATTERN_ADDRESS_BYTES: usize = 2 * 1024;
/// What a compiled regular expression may take, repetitions written out.
const MAX_COMPILED_PATTERN_BYTES: usize = 64 * 1024;
/// How deep the groups of a regular expression may nest.
const MAX_PATTERN_NESTING: u32 = 32;

/// Hosts that a base domain does not stand for, although they are under it: anyone can
/// publish a page there. The Bitwarden clients leave out the same ones.
const HOSTS_OF_OTHER_PEOPLES_PAGES: [&str; 1] = ["script.google.com"];

/// The address of a page a browser shows.
#[derive(Clone, PartialEq, Eq)]
pub struct PageAddress(Url);

impl PageAddress {
    /// `text` as the address of a web page; `None` when it is not an `http` or `https`
    /// one, or is too long. A user name or password in it is dropped.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        parse_web_address(text).map(Self)
    }

    /// The scheme, host and port, with an international name in its ASCII form.
    #[must_use]
    pub fn origin(&self) -> String {
        self.0.origin().ascii_serialization()
    }

    /// Whether the login URI `stored`, with match setting `setting`, stands for this page.
    #[must_use]
    pub fn matches(&self, stored: &str, setting: Option<UriMatch>) -> bool {
        match setting.unwrap_or(UriMatch::Domain) {
            UriMatch::Never => false,
            UriMatch::RegularExpression => self.matches_pattern(stored),
            UriMatch::Domain => self.matches_address(stored, Self::has_domain_of),
            UriMatch::Host => self.matches_address(stored, Self::has_host_of),
            UriMatch::StartsWith => self.matches_address(stored, Self::starts_with),
            UriMatch::Exact => self.matches_address(stored, |page, stored| page.0 == *stored),
        }
    }

    fn matches_address(&self, stored: &str, compare: impl Fn(&Self, &Url) -> bool) -> bool {
        let stored = stored.trim();
        let parsed = if stored.contains("://") {
            parse_web_address(stored)
        } else {
            // A URI without a scheme is not one that says `http`.
            let scheme = if self.is_on_this_machine() { self.0.scheme() } else { "https" };
            parse_web_address(&format!("{scheme}://{stored}"))
        };
        parsed.is_some_and(|stored| {
            (self.is_protected() || stored.scheme() == "http") && compare(self, &stored)
        })
    }

    fn matches_pattern(&self, pattern: &str) -> bool {
        let says_http = || {
            let start = pattern.strip_prefix('^').unwrap_or(pattern);
            start.get(..5).is_some_and(|start| start.eq_ignore_ascii_case("http:"))
        };
        if pattern.is_empty()
            || pattern.len() > MAX_PATTERN_BYTES
            || self.0.as_str().len() > MAX_PATTERN_ADDRESS_BYTES
            || !(self.is_protected() || says_http())
        {
            return false;
        }
        RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(MAX_COMPILED_PATTERN_BYTES)
            .nest_limit(MAX_PATTERN_NESTING)
            .build()
            .is_ok_and(|pattern| pattern.is_match(self.0.as_str()))
    }

    fn has_domain_of(&self, stored: &Url) -> bool {
        let (page_host, stored_host) = (host_of(&self.0), host_of(stored));
        match (registrable_domain(&self.0), registrable_domain(stored)) {
            (Some(page), Some(stored)) => {
                page == stored
                    && (page_host == stored_host
                        || !HOSTS_OF_OTHER_PEOPLES_PAGES.contains(&page_host))
            }
            _ => self.has_host_of(stored),
        }
    }

    /// The ports are compared as written, so `http://site` stands for `https://site`.
    fn has_host_of(&self, stored: &Url) -> bool {
        host_of(&self.0) == host_of(stored) && self.0.port() == stored.port()
    }

    fn starts_with(&self, stored: &Url) -> bool {
        if self.0.origin() != stored.origin() {
            return false;
        }
        let stored_is_a_path = stored.query().is_none() && stored.fragment().is_none();
        self.0.as_str().strip_prefix(stored.as_str()).is_some_and(|rest| {
            !stored_is_a_path
                || rest.is_empty()
                || rest.starts_with(['/', '?', '#'])
                || stored.path().ends_with('/')
        })
    }

    /// Whether nobody on the network can have written the page.
    fn is_protected(&self) -> bool {
        self.0.scheme() == "https" || self.is_on_this_machine()
    }

    fn is_on_this_machine(&self) -> bool {
        match self.0.host() {
            Some(Host::Ipv4(address)) => address.is_loopback(),
            Some(Host::Ipv6(address)) => address.is_loopback(),
            Some(Host::Domain(_)) => {
                let host = host_of(&self.0);
                host == "localhost" || host.ends_with(".localhost")
            }
            None => false,
        }
    }
}

/// Names the site alone: the rest of an address can hold a sign-in token.
impl fmt::Debug for PageAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PageAddress({})", self.origin())
    }
}

fn parse_web_address(text: &str) -> Option<Url> {
    // A browser reads a backslash as a slash and skips tabs and line breaks. No address it
    // reports holds one, and in a stored one they hide what the address is.
    if text.len() > MAX_ADDRESS_BYTES
        || text.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let mut url = Url::parse(text).ok()?;
    if !matches!(url.scheme(), "http" | "https") || host_of(&url).is_empty() {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    Some(url)
}

/// The host in ASCII and lower case, without the dot that ends a full name.
fn host_of(url: &Url) -> &str {
    let host = url.host_str().unwrap_or_default();
    host.strip_suffix('.').unwrap_or(host)
}

/// The name its owner registered, such as `example.co.uk` for `www.example.co.uk`; `None`
/// for an address, a public suffix, and a name under no suffix of the list.
fn registrable_domain(url: &Url) -> Option<&str> {
    let Some(Host::Domain(_)) = url.host() else { return None };
    let host = host_of(url);
    psl::suffix(host.as_bytes()).filter(psl::Suffix::is_known)?;
    psl::domain_str(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(address: &str) -> PageAddress {
        PageAddress::parse(address).unwrap_or_else(|| {
            panic!("(page address): expected an http or https address | received: {address}")
        })
    }

    /// Checks `(page, stored, matches)` rows under one setting.
    fn check(setting: Option<UriMatch>, rows: &[(&str, &str, bool)]) {
        for (address, stored, expected) in rows {
            assert_eq!(
                page(address).matches(stored, setting),
                *expected,
                "({setting:?}, page {address}, URI {stored}): expected {expected}"
            );
        }
    }

    #[test]
    fn a_base_domain_covers_its_hosts_and_no_other_owner() {
        let rows = [
            ("https://github.com/login", "https://github.com", true),
            ("https://gist.github.com/", "https://github.com", true),
            ("https://github.com/", "https://gist.github.com/new", true),
            ("https://github.com:8443/", "github.com", true),
            ("https://GitHub.com./", "github.com", true),
            ("https://github.com/", "https://ana@github.com", true),
            ("https://github.com.evil.example/", "https://github.com", false),
            ("https://github.com.evil.com/", "https://github.com", false),
            ("https://notgithub.com/", "https://github.com", false),
            ("https://evil.com/github.com", "https://github.com", false),
            ("https://github.com@evil.com/", "https://github.com", false),
            ("https://www.example.co.uk/", "https://example.co.uk", true),
            ("https://other.co.uk/", "https://example.co.uk", false),
            ("https://b.github.io/", "https://a.github.io", false),
            ("https://github.io/", "https://a.github.io", false),
            ("https://script.google.com/", "https://google.com", false),
            ("https://script.google.com/", "https://script.google.com", true),
            ("https://accounts.google.com/", "https://google.com", true),
        ];
        check(None, &rows);
        check(Some(UriMatch::Domain), &rows);
    }

    #[test]
    fn a_host_without_a_registered_domain_has_to_be_the_same_with_its_port() {
        check(
            None,
            &[
                ("https://192.168.1.10/", "https://192.168.1.10", true),
                ("https://192.168.2.10/", "https://192.168.1.10", false),
                ("https://192.168.1.10:8443/", "https://192.168.1.10", false),
                ("https://[fd00::1]:8443/", "https://[fd00:0::1]:8443", true),
                ("https://nas.lan/", "nas.lan", true),
                ("https://router.lan/", "nas.lan", false),
                ("https://evil.nas.lan/", "nas.lan", false),
                ("http://localhost:3000/", "localhost:3000", true),
                ("http://localhost:8080/", "localhost:3000", false),
            ],
        );
    }

    #[test]
    fn an_international_name_matches_in_both_of_its_forms() {
        check(
            None,
            &[
                ("https://www.bücher.example.com/", "https://example.com", true),
                ("https://xn--bcher-kva.de/", "https://bücher.de", true),
                ("https://shop.bücher.de/", "https://xn--bcher-kva.de", true),
                // A Cyrillic "а".
                ("https://\u{430}pple.com/", "https://apple.com", false),
                // 公司.cn is a public suffix.
                ("https://a.公司.cn/", "https://b.公司.cn", false),
                ("https://www.a.公司.cn/", "https://a.xn--55qx5d.cn", true),
            ],
        );
    }

    #[test]
    fn a_host_match_compares_the_host_and_the_port_as_written() {
        check(
            Some(UriMatch::Host),
            &[
                ("https://sub.example.com:4000/page", "https://sub.example.com:4000", true),
                ("https://sub.example.com/", "https://sub.example.com:4000", false),
                ("https://sub.example.com:5000/", "https://sub.example.com:4000", false),
                ("https://example.com/", "https://sub.example.com", false),
                ("https://example.com/", "http://example.com", true),
                ("https://example.com/", "https://example.com:443", true),
            ],
        );
    }

    #[test]
    fn starts_with_stops_at_the_host_and_at_a_path_segment() {
        check(
            Some(UriMatch::StartsWith),
            &[
                ("https://example.com/team/login", "https://example.com/team", true),
                ("https://example.com/team/login", "https://example.com/team/", true),
                ("https://example.com/team?next=1", "https://example.com/team", true),
                ("https://example.com/team", "https://example.com", true),
                ("https://example.com/teams", "https://example.com/team", false),
                ("https://example.com/team/../other", "https://example.com/team", false),
                ("https://example.com/in?as=ana", "https://example.com/in?as=", true),
                ("https://example.com.evil.com/", "https://example.com", false),
                ("https://example.com:8443/", "https://example.com", false),
            ],
        );
    }

    #[test]
    fn an_exact_match_is_the_same_address() {
        check(
            Some(UriMatch::Exact),
            &[
                ("https://example.com/login", "https://example.com/login", true),
                ("https://example.com/", "HTTPS://EXAMPLE.com:443", true),
                ("https://example.com/login?a=1", "https://example.com/login", false),
                ("https://example.com/login/", "https://example.com/login", false),
                ("https://example.com/#/login", "https://example.com/", false),
            ],
        );
    }

    #[test]
    fn a_regular_expression_is_tried_on_the_whole_address() {
        let group_bomb = format!("{}a{}", "(".repeat(100), ")".repeat(100));
        let long = "a".repeat(MAX_PATTERN_BYTES + 1);
        let page_of_as = format!("https://example.com/{}", "a".repeat(2000));
        let long_page = format!("https://example.com/{}", "a".repeat(MAX_PATTERN_ADDRESS_BYTES));
        check(
            Some(UriMatch::RegularExpression),
            &[
                ("https://a.example.com/x", r"^https://[a-z]+\.example\.com/", true),
                ("https://a.example.com/x", r"^HTTPS://A\.", true),
                ("https://a.example.org/x", r"^https://[a-z]+\.example\.com/", false),
                ("https://example.com/", "", false),
                ("https://example.com/", "(", false),
                ("https://example.com/", "^(?=https)", false),
                (&page_of_as, r"((a{100}){100}){100}", false),
                (&page_of_as, &group_bomb, false),
                (&page_of_as, &long, false),
                (&long_page, r"^https://example\.com/", false),
                // Catastrophic for an engine that backtracks.
                (&page_of_as, r"^https://example\.com/(a+)+$", true),
                (&page_of_as, r"^https://example\.com/(a+)+b$", false),
            ],
        );
    }

    #[test]
    fn never_matches_nothing() {
        check(Some(UriMatch::Never), &[("https://example.com/", "https://example.com/", false)]);
    }

    #[test]
    fn a_page_without_encryption_needs_a_uri_that_says_http() {
        for setting in [None, Some(UriMatch::Host), Some(UriMatch::StartsWith)] {
            check(
                setting,
                &[
                    ("http://example.com/", "http://example.com", true),
                    ("http://example.com/", "https://example.com", false),
                    ("http://example.com/", "example.com", false),
                    ("http://127.0.0.1:8080/", "127.0.0.1:8080", true),
                    ("http://app.localhost/", "app.localhost", true),
                ],
            );
        }
        check(
            Some(UriMatch::RegularExpression),
            &[
                ("http://example.com/", r"^http://example\.com/", true),
                ("http://example.com/", r"example\.com", false),
                ("http://example.com/", r"^https?://example\.com/", false),
            ],
        );
    }

    #[test]
    fn a_uri_that_is_not_a_web_address_matches_nothing() {
        for setting in
            [None, Some(UriMatch::Host), Some(UriMatch::StartsWith), Some(UriMatch::Exact)]
        {
            for stored in [
                "",
                " ",
                "https://",
                "androidapp://com.example",
                "ssh://example.com",
                "https://exa mple.com",
                "https://example.com\\@evil.com",
                "https://exam\nple.com",
                "https://example.com:99999",
            ] {
                assert!(
                    !page("https://example.com/").matches(stored, setting),
                    "({setting:?}, URI {stored:?}): expected no match"
                );
            }
        }
    }

    #[test]
    fn only_a_web_page_has_a_page_address() {
        for address in [
            "about:blank",
            "chrome://settings",
            "file:///etc/passwd",
            "data:text/html,x",
            "example.com",
            "https://",
        ] {
            assert_eq!(PageAddress::parse(address), None, "({address}): expected no page");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_ADDRESS_BYTES));
        assert_eq!(PageAddress::parse(&long), None, "(long address): expected no page");
    }

    #[test]
    fn the_origin_and_the_debug_form_leave_out_the_path_and_the_user() {
        let page = page("https://ana:pw@Bücher.de:8443/reset?token=t");
        assert_eq!(page.origin(), "https://xn--bcher-kva.de:8443");
        assert_eq!(format!("{page:?}"), "PageAddress(https://xn--bcher-kva.de:8443)");
    }
}
