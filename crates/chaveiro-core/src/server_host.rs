// SPDX-License-Identifier: GPL-3.0-or-later

//! Which hosts a server URL may name, and which of them are loopback.
//!
//! The configuration check and the vault client's URL check both call this module, so a
//! server the file loads under is a server the client connects to, and the host a dialog
//! shows (see [`crate::source_words`]) is the host the connection reaches.
//!
//! A host that the WHATWG URL standard reads as an IPv4 address in a shorthand is refused:
//! `2130706433`, `0x7f000001`, `0x7f.1` and `127.1` all mean 127.0.0.1 to that standard and
//! to glibc's resolver, but to nothing at all on Windows, and a dialog showing the number
//! would not tell the user that the agent reaches loopback. The standard's own rule is the
//! test: a host whose last label is a decimal or `0x` hexadecimal number is an IPv4
//! address, and anything but four plain decimal parts is refused. Canonicalising instead
//! would make the shown and the reached host agree too, but no server needs to be written
//! that way, and a refusal leaves one spelling for each address in the file, the dialogs
//! and the audit log.
//!
//! A name with a character a URL host cannot hold (`%`, `\`, a space, a control, `<`, `>`,
//! `^`, `|`) is refused as well: each parser that sees it does something else with it.

use std::net::Ipv4Addr;

use crate::source_words::ascii_host;

/// Why a server URL's host is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostFault {
    /// The host has a character URL hosts cannot hold, or no ASCII form.
    NotAHost,
    /// An all-decimal address with a part written with a leading zero, which some
    /// resolvers read as octal.
    LeadingZero,
    /// An IPv4 address that is not four plain decimal parts: a shorthand, hexadecimal or
    /// out-of-range parts, or a trailing dot.
    NumericShorthand,
    /// A bracketed host that is not an IPv6 address, or text after its `]` that is not
    /// `:port`. A zone id (`[fe80::1%25eth0]`) is refused too: no server needs one.
    BadIpv6Literal,
}

impl HostFault {
    /// What a host needs to be, for an error of the form `(what): expected X | received: Y`.
    #[must_use]
    pub const fn expected(self) -> &'static str {
        match self {
            Self::NotAHost => {
                "a host name of URL host characters (no %, \\, space, control or <>^|)"
            }
            Self::LeadingZero => "IPv4 octets without leading zeros",
            Self::NumericShorthand => {
                "an IPv4 address of four decimal parts a.b.c.d (no shorthand, hex or trailing dot)"
            }
            Self::BadIpv6Literal => {
                "an IPv6 address in brackets, alone or followed by :port (no zone id)"
            }
        }
    }
}

/// The host of `authority`, `host[:port]`, brackets kept on an IPv6 literal. Nothing may
/// follow a literal's `]` but `:` and the port's digits: a parser that stops at the `]`
/// would otherwise read `[::1]evil.example` as loopback while another reads the whole as
/// the host. For a name the port's text is not checked here.
///
/// # Errors
/// [`HostFault::BadIpv6Literal`] for a literal with no `]` or with other text after it.
pub fn authority_host(authority: &str) -> Result<&str, HostFault> {
    if !authority.starts_with('[') {
        return Ok(authority.split(':').next().unwrap_or_default());
    }
    let Some(end) = authority.find(']') else { return Err(HostFault::BadIpv6Literal) };
    let (host, after) = authority.split_at(end + 1);
    let well_formed = after.is_empty()
        || after
            .strip_prefix(':')
            .is_some_and(|port| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()));
    if well_formed { Ok(host) } else { Err(HostFault::BadIpv6Literal) }
}

/// Why `host`, a server URL's host without its port, is refused, or `None` when it may be
/// used. An empty host is the caller's to refuse. An IPv6 literal in brackets must hold an
/// IPv6 address.
#[must_use]
pub fn host_fault(host: &str) -> Option<HostFault> {
    if let Some(inside) = host.strip_prefix('[') {
        let is_address = inside
            .strip_suffix(']')
            .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok());
        return (!is_address).then_some(HostFault::BadIpv6Literal);
    }
    // The same mapping the connection and the dialogs take: a fullwidth digit or an
    // ideographic full stop is an ASCII one by then.
    let Some(ascii) = ascii_host(host) else { return Some(HostFault::NotAHost) };
    if !ends_in_a_number(&ascii) || ascii.parse::<Ipv4Addr>().is_ok() {
        return None;
    }
    Some(if has_leading_zero_octet(&ascii) {
        HostFault::LeadingZero
    } else {
        HostFault::NumericShorthand
    })
}

/// Whether plain `http` may be used for `host`, written as in the URL: `localhost`, `[::1]`
/// or an address in 127.0.0.0/8 of four plain decimal parts. A name written in other
/// scripts is never loopback as written, even when its ASCII form is `localhost`.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "[::1]"
        || host.parse::<Ipv4Addr>().is_ok_and(|address| address.is_loopback())
}

/// The WHATWG "ends in a number" test: after one trailing dot, the last label is all
/// decimal digits, or `0x` followed by hexadecimal digits (possibly none). Such a host is
/// an IPv4 address to a URL parser, never a name.
fn ends_in_a_number(host: &str) -> bool {
    let mut labels: Vec<&str> = host.split('.').collect();
    if labels.last() == Some(&"") {
        if labels.len() == 1 {
            return false;
        }
        labels.pop();
    }
    let Some(last) = labels.last().filter(|label| !label.is_empty()) else { return false };
    last.bytes().all(|byte| byte.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// True when `host` is all digits and dots, with some part longer than one digit that
/// starts with `0`.
fn has_leading_zero_octet(host: &str) -> bool {
    let mut parts = host.split('.');
    parts.clone().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
        && parts.any(|part| part.len() > 1 && part.starts_with('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every spelling of 127.0.0.1 a URL parser or a resolver takes besides the dotted quad.
    const LOOPBACK_SHORTHANDS: &[&str] = &[
        "2130706433",
        "0x7f000001",
        "0X7F000001",
        "0x7f.1",
        "0x7f.0.1",
        "0x7f.0x0.0x0.0x1",
        "127.1",
        "127.0.1",
        "127.0.0.1.",
        "0177.0.0.1",
        "017700000001",
        "0x7f.0.0.0x1",
        // Fullwidth digits and an ideographic full stop map to ASCII before the test.
        "\u{ff11}\u{ff12}\u{ff17}\u{3002}1",
    ];

    #[test]
    fn a_numeric_shorthand_is_refused_as_one() {
        for host in LOOPBACK_SHORTHANDS {
            assert!(
                matches!(
                    host_fault(host),
                    Some(HostFault::NumericShorthand | HostFault::LeadingZero)
                ),
                "(host {host:?}): expected a refusal as an IPv4 shorthand | received: {:?}",
                host_fault(host)
            );
        }
    }

    #[test]
    fn out_of_range_and_odd_numeric_hosts_are_refused() {
        for host in [
            "256.0.0.1",
            "1.2.3.256",
            "1.2.3.4.5",
            "4294967296",
            "0x100000000",
            "0xffffffffff",
            "1.2.3",
            "0x",
            "0",
            "1.2.3.4.",
            "1.2.3.0x4",
            // A name under a numeric last label is an address to a URL parser.
            "vault.example.123",
            "vault.0x1f",
        ] {
            assert_eq!(
                host_fault(host),
                Some(HostFault::NumericShorthand),
                "(host {host:?}): expected a refusal as an IPv4 shorthand"
            );
        }
    }

    #[test]
    fn an_octal_looking_part_is_refused_for_its_leading_zero() {
        for host in ["127.0.0.01", "010.0.0.1", "0127.1", "00.1.2.3", "1.2.3.007"] {
            assert_eq!(
                host_fault(host),
                Some(HostFault::LeadingZero),
                "(host {host:?}): expected a refusal for a leading zero"
            );
        }
    }

    #[test]
    fn dotted_quads_names_and_ipv6_literals_are_taken() {
        for host in [
            "127.0.0.1",
            "0.0.0.0",
            "10.0.0.255",
            "255.255.255.255",
            "localhost",
            "vault.example.com",
            "vault.example.com.",
            "vault01.example",
            "01.example",
            "0x7f.example",
            "a1",
            "1a",
            "xn--vult-53d.example.com",
            "b\u{fc}cher.example",
            "[::1]",
            "[2001:DB8::1]",
        ] {
            assert_eq!(host_fault(host), None, "(host {host:?}): expected it taken");
        }
    }

    #[test]
    fn a_host_with_a_character_a_url_cannot_hold_is_refused() {
        for host in [
            "vault%2eexample.com",
            "%31%32%37.0.0.1",
            "vault\\.example.com",
            "vault.example.com\\",
            "va ult.example.com",
            "vault\u{7f}.example.com",
            "vault\u{1}.example.com",
            "vault<.example.com",
            "vault>.example.com",
            "vault^.example.com",
            "vault|.example.com",
            "vault\u{ff20}evil.example",
            "vault\u{ff05}2e.example",
        ] {
            assert_eq!(
                host_fault(host),
                Some(HostFault::NotAHost),
                "(host {host:?}): expected a refusal for a character a host cannot hold"
            );
        }
    }

    #[test]
    fn a_bracketed_host_must_be_an_ipv6_address() {
        for host in ["[::1]", "[2001:DB8::1]", "[::ffff:127.0.0.1]", "[fe80::1]"] {
            assert_eq!(host_fault(host), None, "(host {host:?}): expected it taken");
        }
        for host in [
            "[]",
            "[evil.example]",
            "[127.0.0.1]",
            "[::1",
            "[::1]evil.example",
            "[::g]",
            // A zone id: refused, no server needs a link-local address.
            "[fe80::1%25eth0]",
            "[fe80::1%eth0]",
        ] {
            assert_eq!(
                host_fault(host),
                Some(HostFault::BadIpv6Literal),
                "(host {host:?}): expected a refusal as an IPv6 literal"
            );
        }
    }

    #[test]
    fn nothing_but_a_port_follows_an_ipv6_literal() {
        for (authority, host) in [
            ("[::1]", "[::1]"),
            ("[::1]:8222", "[::1]"),
            ("[2001:db8::1]:443", "[2001:db8::1]"),
            ("vault.example.com", "vault.example.com"),
            ("vault.example.com:8443", "vault.example.com"),
            ("", ""),
        ] {
            assert_eq!(authority_host(authority), Ok(host), "(authority {authority:?})");
        }
        for authority in [
            "[::1]evil.example",
            "[::1]evil.example:8222",
            "[::1]:",
            "[::1]:80a",
            "[::1]:8222:1",
            "[::1]x:8222",
            "[::1",
            "[",
        ] {
            assert_eq!(
                authority_host(authority),
                Err(HostFault::BadIpv6Literal),
                "(authority {authority:?}): expected a refusal"
            );
        }
    }

    #[test]
    fn every_refusal_says_what_a_host_needs() {
        for fault in [
            HostFault::NotAHost,
            HostFault::LeadingZero,
            HostFault::NumericShorthand,
            HostFault::BadIpv6Literal,
        ] {
            assert!(!fault.expected().is_empty(), "(fault {fault:?}): expected a description");
        }
        assert_ne!(HostFault::NotAHost.expected(), HostFault::NumericShorthand.expected());
    }

    #[test]
    fn loopback_is_localhost_ipv6_loopback_and_a_plain_127_quad() {
        for host in ["localhost", "LocalHost", "[::1]", "127.0.0.1", "127.255.255.254", "127.1.2.3"]
        {
            assert!(is_loopback_host(host), "(host {host:?}): expected loopback");
        }
        for host in [
            "vault.example.com",
            "localhost.example.com",
            "127.0.0.1.evil.example",
            "127.evil.example.com",
            "128.0.0.1",
            "10.0.0.1",
            "0.0.0.0",
            "[::2]",
            "[::ffff:127.0.0.1]",
            // The shorthands mean loopback to a parser, and are refused, not loopback.
            "127.1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "127.0.0.01",
            "127.0.0.1.",
            // A look-alike `l` is not the `localhost` the file wrote.
            "\u{ff4c}ocalhost",
        ] {
            assert!(!is_loopback_host(host), "(host {host:?}): expected not loopback");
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

    #[test]
    fn ends_in_a_number_follows_the_url_standard() {
        for host in ["1", "127.1", "a.0x", "a.0X1F", "1.2.3.4.", "a.b.12"] {
            assert!(ends_in_a_number(host), "(host {host:?}): expected a number at its end");
        }
        for host in ["", ".", "a", "a.1b", "1.a", "a.0xg", "a.b.", "1..", "x.0x1.com"] {
            assert!(!ends_in_a_number(host), "(host {host:?}): expected no number at its end");
        }
    }
}
