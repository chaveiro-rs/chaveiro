// SPDX-License-Identifier: GPL-3.0-or-later

//! Which login answers a Git credential request.
//!
//! A login matches by its URIs, compared part by part and never as text: the protocol,
//! the host and the port, and the path where the URI's match setting asks for it. A URI
//! without a protocol stands for `https` only, so a password is not sent over `http`
//! unless the item says `http`. A base domain match, which needs the public suffix list,
//! is taken as a host match, and a regular expression matches nothing: both refuse more
//! than the official clients do, never less.

use chaveiro_proto::{ControlError, ErrorCode, NO_LOGIN_REASON, VaultCredentialQuery};
use chaveiro_vault::model::{ItemType, SecretField, UriMatch};

use super::{Refusal, VaultItem, shown_name};

/// An address, in the parts that are compared.
#[derive(Debug, PartialEq, Eq)]
struct Address {
    /// Lower case; `None` for a URI written without one.
    scheme: Option<String>,
    /// Lower case, without a trailing dot.
    host: String,
    /// As written.
    port: Option<u16>,
    /// Without the slashes at its ends.
    path: String,
}

impl Address {
    /// `text` as `[scheme://][user@]host[:port][/path]`; `None` for anything else.
    fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
            return None;
        }
        let (scheme, rest) = match text.split_once("://") {
            Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
            None => (None, text),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
        // An IPv6 address is in brackets, and its colons are not a port's.
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, Some(port.parse().ok()?)),
            _ => (authority, None),
        };
        let host = host.strip_suffix('.').unwrap_or(host).to_lowercase();
        if host.is_empty() {
            return None;
        }
        let path = tail.split(['?', '#']).next().unwrap_or_default().trim_matches('/');
        Some(Self { scheme, host, port, path: path.to_owned() })
    }

    fn effective_port(&self, scheme: &str) -> Option<u16> {
        self.port.or(match scheme {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        })
    }
}

/// The address a query names, as the dialog and the audit log show it.
pub(super) fn shown_address(query: &VaultCredentialQuery) -> Result<String, ControlError> {
    let shown = format!("{}://{}", query.protocol, query.host);
    let plain = |part: &str| !part.is_empty() && !part.contains(['/', '@', '?', '#']);
    if plain(&query.protocol) && plain(&query.host) && Address::parse(&shown).is_some() {
        Ok(shown)
    } else {
        Err(ControlError::new(
            ErrorCode::Failed,
            format!(
                "(git-credential): expected a protocol and a host | received: protocol {:?} and \
                 host {:?}",
                query.protocol, query.host
            ),
        ))
    }
}

/// Whether the URI `stored`, with match setting `setting`, stands for `wanted`.
fn uri_matches(stored: &str, setting: Option<UriMatch>, wanted: &Address) -> bool {
    let Some(stored) = Address::parse(stored) else { return false };
    let scheme = wanted.scheme.as_deref().unwrap_or_default();
    if stored.scheme.as_deref().unwrap_or("https") != scheme
        || stored.host != wanted.host
        || stored.effective_port(scheme) != wanted.effective_port(scheme)
    {
        return false;
    }
    match setting {
        None | Some(UriMatch::Domain | UriMatch::Host) => true,
        Some(UriMatch::StartsWith) => {
            stored.path.is_empty()
                || wanted
                    .path
                    .strip_prefix(&stored.path)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        }
        Some(UriMatch::Exact) => stored.path == wanted.path,
        Some(UriMatch::RegularExpression | UriMatch::Never) => false,
    }
}

/// The one login with a password that matches `query`, and has its user name when it
/// names one. A login whose password its organization hides stands aside for one that
/// can be given; when only hidden ones match, one of them is returned, for the release
/// to refuse by name.
pub(super) fn find_login<'a>(
    items: &'a [VaultItem],
    query: &VaultCredentialQuery,
) -> Result<&'a VaultItem, Refusal> {
    let shown = format!("{}://{}", query.protocol, query.host);
    let wanted = Address::parse(&format!("{shown}/{}", query.path.as_deref().unwrap_or_default()));
    let matches = |item: &&VaultItem| {
        item.item_type == ItemType::Login
            && item.stored_secrets.contains(&SecretField::Password)
            && query.username.as_ref().is_none_or(|name| item.username.as_ref() == Some(name))
            && wanted.as_ref().is_some_and(|wanted| {
                item.uris.iter().enumerate().any(|(index, uri)| {
                    uri_matches(uri, item.uri_matches.get(index).copied().flatten(), wanted)
                })
            })
    };
    let mut candidates: Vec<&VaultItem> = items.iter().filter(matches).collect();
    if candidates.iter().any(|item| !item.password_hidden) {
        candidates.retain(|item| !item.password_hidden);
    } else {
        candidates.truncate(1);
    }
    match candidates.as_slice() {
        [item] => Ok(item),
        [] => Err(Refusal::new(
            NO_LOGIN_REASON,
            format!(
                "(git-credential): expected a login with a password for {shown} | received: none"
            ),
        )),
        several => {
            let lines: String = several
                .iter()
                .map(|item| {
                    let username = item.username.as_deref().unwrap_or("-");
                    format!("\n  {}  {username}  {}", shown_name(item), item.id)
                })
                .collect();
            Err(Refusal::new(
                "ambiguous-login",
                format!(
                    "(git-credential): expected one login for {shown} | received: {} of them; give \
                     Git the user name, as in {}://<user>@{}:{lines}",
                    several.len(),
                    query.protocol,
                    query.host
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(text: &str) -> Address {
        Address::parse(text).unwrap()
    }

    #[test]
    fn a_uri_matches_by_protocol_host_and_port_and_never_as_text() {
        let github = address("https://github.com");
        for matching in [
            "https://github.com",
            "github.com",
            "HTTPS://GitHub.com./login?next=1",
            "https://ana@github.com:443/",
        ] {
            assert!(uri_matches(matching, None, &github), "({matching}): expected a match");
        }
        for other in [
            "http://github.com",
            "https://github.com.example.net",
            "https://gist.github.com",
            "https://notgithub.com",
            "https://github.com:8443",
            "https://example.net/github.com",
            "https://github.com\\@example.net",
            "ssh://github.com",
            "github",
            "",
        ] {
            assert!(!uri_matches(other, None, &github), "({other}): expected no match");
        }
        let plain = address("http://forge.lan");
        assert!(uri_matches("http://forge.lan", None, &plain));
        assert!(!uri_matches("forge.lan", None, &plain), "(http needs an item that says http)");
        assert!(uri_matches("[::1]:8080", None, &address("https://[::1]:8080")));
    }

    #[test]
    fn the_items_match_setting_narrows_a_match() {
        let repo = address("https://forge.example/team/repo.git");
        let cases = [
            (UriMatch::Domain, "https://forge.example", true),
            (UriMatch::Host, "https://forge.example/other", true),
            (UriMatch::StartsWith, "https://forge.example/team", true),
            (UriMatch::StartsWith, "https://forge.example/te", false),
            (UriMatch::Exact, "https://forge.example/team/repo.git", true),
            (UriMatch::Exact, "https://forge.example/team", false),
            (UriMatch::RegularExpression, "https://forge.example", false),
            (UriMatch::Never, "https://forge.example/team/repo.git", false),
        ];
        for (setting, stored, expected) in cases {
            assert_eq!(
                uri_matches(stored, Some(setting), &repo),
                expected,
                "({setting:?}, {stored}): expected {expected}"
            );
        }
    }

    #[test]
    fn a_query_that_is_not_a_protocol_and_a_host_is_refused() {
        let query = |protocol: &str, host: &str| VaultCredentialQuery {
            protocol: protocol.into(),
            host: host.into(),
            path: None,
            username: None,
        };
        assert_eq!(
            shown_address(&query("https", "a.example:8443")).unwrap(),
            "https://a.example:8443"
        );
        for (protocol, host) in
            [("", "a"), ("https", ""), ("https", "a/b"), ("https", "u@a"), ("https", "a\nb")]
        {
            let error = shown_address(&query(protocol, host)).unwrap_err();
            assert!(error.message.contains("a protocol and a host"), "received: {error}");
        }
    }
}
