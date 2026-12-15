// SPDX-License-Identifier: GPL-3.0-or-later

//! A vault's source in the words the agent shows: the warning of a dialog that takes the
//! vault's password, the same warning at a terminal, the reload dialog and the audit log.
//! Every one of them goes through [`bitwarden_source_words`] or [`database_words`], so they
//! never disagree about what a vault reads.
//!
//! A server is shown as it is reached, not as the configuration spells it: the host in
//! lower case, an internationalized name in its ASCII form (`xn--…`), so a Cyrillic `а`
//! never passes for a Latin `a`, the port only when it is not the scheme's own, and the
//! scheme only when it is not `https`. Its path stays, since the API lives under it.
//!
//! Each part is cut to a bound with an ellipsis in its middle, so a long value cannot push
//! the part that tells it apart out of the dialog's list: the start and the end of a host,
//! a path or an email stay in view. Characters that hide or reorder text are left out, as
//! [`crate::display_text::without_disguises`] does for names from other programs.

use crate::display_text::without_disguises;

/// The most characters shown of a server's host and port. The bounds of this module keep
/// the line that names a vault's source to three lines of the dialog's list, which shows
/// it whole at the dialog's smallest height, and to four for a value of the widest
/// letters. The ellipsis is a place a line may break, so no part is cut at the right.
/// The prompter's tests check both.
pub const MAX_HOST_CHARS: usize = 32;

/// The most characters shown of the path a server's API lives under.
pub const MAX_SERVER_PATH_CHARS: usize = 12;

/// The most characters shown of an account's email.
pub const MAX_EMAIL_CHARS: usize = 32;

/// The most characters shown of a KeePass database's path: as much as a folder line of
/// the dialog, two lines of its list.
pub const MAX_DATABASE_PATH_CHARS: usize = 56;

/// The ASCII form of `host`, a name the configuration wrote: an internationalized name in
/// Punycode (`xn--…`), in lower case, as a resolver looks it up. `None` for a name that is
/// not a valid host, such as one that maps to a character URLs forbid (a fullwidth `＠` is
/// an `@`). An IPv6 literal in brackets is not a name; it is left to the caller.
#[must_use]
pub fn ascii_host(host: &str) -> Option<String> {
    idna::domain_to_ascii_cow(host.as_bytes(), idna::AsciiDenyList::URL)
        .ok()
        .map(std::borrow::Cow::into_owned)
        .filter(|ascii| !ascii.is_empty())
}

/// A Bitwarden server, and in brackets the account the configuration names:
/// `vault.example.com (ana@example.com)`. See the module docs.
#[must_use]
pub fn bitwarden_source_words(server: &str, email: Option<&str>) -> String {
    let server = server_words(server);
    match email.filter(|email| !email.is_empty()) {
        Some(email) => format!("{server} ({})", email_words(email)),
        None => server,
    }
}

/// An account's email, cleaned and cut to [`MAX_EMAIL_CHARS`].
#[must_use]
pub fn email_words(email: &str) -> String {
    elide_middle(&without_disguises(email), MAX_EMAIL_CHARS)
}

/// A KeePass database's path as the configuration writes it, cut to
/// [`MAX_DATABASE_PATH_CHARS`].
#[must_use]
pub fn database_words(path: &str) -> String {
    elide_middle(&without_disguises(path), MAX_DATABASE_PATH_CHARS)
}

/// A server's base URL as it is reached: see the module docs. A value that is not a URL,
/// which the configuration refuses, is shown cleaned and cut but otherwise as it is.
#[must_use]
pub fn server_words(server: &str) -> String {
    let server = without_disguises(server);
    let Some((scheme, rest)) = server.split_once("://") else {
        return elide_middle(&server, MAX_HOST_CHARS + MAX_SERVER_PATH_CHARS);
    };
    let scheme = scheme.to_ascii_lowercase();
    let rest = rest.trim_end_matches('/');
    let (authority, path) = rest.find('/').map_or((rest, ""), |slash| rest.split_at(slash));
    // An IPv6 literal keeps its brackets; its colons are not the port's.
    let (host, port) = if authority.starts_with('[') {
        match authority.find(']') {
            Some(end) => {
                let (host, after) = authority.split_at(end + 1);
                (host, after.strip_prefix(':'))
            }
            None => (authority, None),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let host = if host.is_ascii() {
        host.to_ascii_lowercase()
    } else {
        // The configuration refuses a name with no ASCII form, but an older baseline may
        // still record one: its characters are spelled out rather than shown.
        ascii_host(host).unwrap_or_else(|| spelled_out(host))
    };
    let default_port = match scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let port = port.filter(|port| !port.is_empty() && port.parse::<u16>().ok() != default_port);
    let address = match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    let scheme = if scheme == "https" { String::new() } else { format!("{scheme}://") };
    format!(
        "{scheme}{}{}",
        elide_middle(&address, MAX_HOST_CHARS),
        elide_middle(path, MAX_SERVER_PATH_CHARS)
    )
}

/// `host` in lower case with each character outside ASCII spelled as `\u{430}`.
fn spelled_out(host: &str) -> String {
    host.chars()
        .map(|character| {
            if character.is_ascii() {
                character.to_ascii_lowercase().to_string()
            } else {
                character.escape_unicode().to_string()
            }
        })
        .collect()
}

/// `text` cut to `max_chars` characters by putting an ellipsis in place of its middle, so
/// both its start and its end stay. Text that fits is returned as it is.
#[must_use]
pub fn elide_middle(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_owned();
    }
    let kept = max_chars.saturating_sub(1);
    let head = kept.div_ceil(2);
    let tail = kept - head;
    let start: String = text.chars().take(head).collect();
    let end: String = text.chars().skip(count - tail).collect();
    format!("{start}\u{2026}{end}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_homoglyph_host_is_shown_in_its_ascii_form() {
        // `vаult` with a Cyrillic `а` (U+0430): shown as the name a resolver looks up.
        let shown = server_words("https://v\u{430}ult.example.com");
        assert!(
            shown.starts_with("xn--") && shown.ends_with(".example.com") && shown.is_ascii(),
            "(homoglyph host): expected xn--….example.com | received: {shown}"
        );
        assert_eq!(shown, "xn--vult-53d.example.com");
        assert_eq!(server_words("https://B\u{fc}cher.Example"), "xn--bcher-kva.example");
        assert_eq!(
            ascii_host("v\u{430}ult.example.com").as_deref(),
            Some("xn--vult-53d.example.com")
        );
    }

    #[test]
    fn a_host_with_no_ascii_form_is_not_a_host() {
        // A fullwidth `＠` maps to `@`, which no host may hold; a lone space is no name.
        for host in ["vault\u{ff20}evil.example", "vault example.com", ""] {
            assert_eq!(ascii_host(host), None, "(host {host:?}): expected no ASCII form");
        }
        // Spelled out, never shown as written.
        assert_eq!(
            server_words("https://V\u{430}ult\u{ff20}evil.example"),
            "v\\u{430}ult\\u{ff20}evil.example"
        );
    }

    #[test]
    fn the_scheme_and_port_show_only_when_they_are_not_the_defaults() {
        let cases = [
            ("https://Vault.Example.com", "vault.example.com"),
            ("https://vault.example.com/", "vault.example.com"),
            ("https://vault.example.com:443", "vault.example.com"),
            ("HTTPS://vault.example.com:0443", "vault.example.com"),
            ("https://vault.example.com:8443", "vault.example.com:8443"),
            ("https://vault.example.com:80", "vault.example.com:80"),
            ("http://localhost:8222", "http://localhost:8222"),
            ("http://localhost:80", "http://localhost"),
            ("http://[::1]:8222", "http://[::1]:8222"),
            ("https://[2001:DB8::1]", "[2001:db8::1]"),
            ("https://[2001:db8::1]:443/vw", "[2001:db8::1]/vw"),
            ("https://vault.example.com:8443/bitwarden", "vault.example.com:8443/bitwarden"),
        ];
        for (server, expected) in cases {
            assert_eq!(server_words(server), expected, "(server {server:?})");
        }
    }

    #[test]
    fn a_long_host_or_path_keeps_both_ends() {
        let host = format!("vault.example.com.{}.attacker.net", "x".repeat(80));
        let shown = server_words(&format!("https://{host}"));
        assert_eq!(shown.chars().count(), MAX_HOST_CHARS);
        assert_eq!(shown, "vault.example.co\u{2026}xx.attacker.net");
        let path = format!("/{}/bitwarden", "prefix".repeat(10));
        assert_eq!(
            server_words(&format!("https://vault.example.com{path}")),
            "vault.example.com/prefi\u{2026}arden"
        );
        let database = format!("/home/ana/{}/vault.kdbx", "folder/".repeat(20));
        let shown = database_words(&database);
        assert_eq!(shown.chars().count(), MAX_DATABASE_PATH_CHARS);
        assert!(
            shown.starts_with("/home/ana/fold") && shown.ends_with("/vault.kdbx"),
            "(long database path): expected both ends | received: {shown}"
        );
        let email = format!("ana.{}@example.com", "a".repeat(60));
        let shown = bitwarden_source_words("https://vault.example.com", Some(&email));
        assert_eq!(shown, "vault.example.com (ana.aaaaaaaaaaaa\u{2026}aaa@example.com)");
    }

    #[test]
    fn the_account_follows_the_server_and_disguises_are_left_out() {
        assert_eq!(email_words("ana@example.com"), "ana@example.com");
        assert_eq!(email_words(&format!("{}@x\u{202e}", "a".repeat(40))).chars().count(), 32);
        assert_eq!(
            bitwarden_source_words("https://vault.example.com", Some("ana@example.com")),
            "vault.example.com (ana@example.com)"
        );
        assert_eq!(bitwarden_source_words("https://vault.example.com", None), "vault.example.com");
        assert_eq!(
            bitwarden_source_words("https://vault.example.com", Some("")),
            "vault.example.com"
        );
        assert_eq!(
            bitwarden_source_words("https://vault.example.com/\u{202e}moc", Some("ana\u{200b}@x")),
            "vault.example.com/moc (ana@x)"
        );
        assert_eq!(database_words("~/my\u{202e}vault.kdbx\n"), "~/myvault.kdbx");
        assert_eq!(server_words("not a url"), "not a url");
    }

    #[test]
    fn elide_middle_keeps_text_that_fits_and_cuts_to_the_bound() {
        assert_eq!(elide_middle("short", 5), "short");
        assert_eq!(elide_middle("abcdefghij", 5), "ab\u{2026}ij");
        assert_eq!(elide_middle("abcdefghij", 6), "abc\u{2026}ij");
        assert_eq!(elide_middle("abcdef", 1), "\u{2026}");
        assert_eq!(elide_middle("\u{65e5}\u{672c}\u{8a9e}\u{6587}", 3), "\u{65e5}\u{2026}\u{6587}");
    }
}
