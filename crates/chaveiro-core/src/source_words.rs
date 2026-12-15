// SPDX-License-Identifier: GPL-3.0-or-later

//! A vault's source in the words the agent shows: the warning of a dialog that takes the
//! vault's password, the same warning at a terminal, the headline and subject line of that
//! dialog, and the reload dialog. Every one of them goes through [`bitwarden_source_words`],
//! [`server_words`], [`email_words`] or [`database_words`], so they never disagree about
//! what a vault reads. The audit log records the same words [`Fit::Whole`].
//!
//! A server is shown as it is reached, not as the configuration spells it: the host as
//! [`ascii_host`] gives it to the connection, so an internationalized name reads in its
//! ASCII form (`xn--…`) and a Cyrillic `а` never passes for a Latin `a`; the port only when
//! it is not the scheme's own; the scheme only when it is not `https`. Its path stays,
//! since the API lives under it.
//!
//! [`Fit::Cut`] shortens a long value so the part that tells it apart stays in view:
//! - a host loses whole labels at its left, never at its right, so the registrable domain
//!   is always whole; one whose last three labels do not fit is shown whole;
//! - an email keeps its domain and loses the middle of the part before the `@`;
//! - a database path keeps its file name and the folder holding it, and loses the middle
//!   of the folders above;
//! - a server's path loses its middle.
//!
//! A cut is made between grapheme clusters, never inside one, and each kept end of a cut
//! email or path sits in its own directional isolate (U+2068 … U+2069), so text written
//! right to left cannot carry the ends across the ellipsis. Characters that hide or reorder
//! text are left out of an email, a path and the fallback that spells a host out, as
//! [`crate::display_text::without_disguises`] does for names from other programs; never
//! out of a host before its ASCII form is taken, since the connection keeps them.

use unicode_segmentation::UnicodeSegmentation;

use crate::display_text::without_disguises;

/// The most characters shown of a server's host before its left labels are cut. The
/// bounds of this module keep the line that names a vault's source to about three lines
/// of the dialog's list. A value shown whole wraps at its dots, which the dialog makes
/// places a line may break; the prompter's tests check both.
pub const MAX_HOST_CHARS: usize = 32;

/// The most characters shown of the path a server's API lives under.
pub const MAX_SERVER_PATH_CHARS: usize = 12;

/// The most characters shown of an account's email, unless its domain alone is longer.
pub const MAX_EMAIL_CHARS: usize = 32;

/// The most characters shown of a KeePass database's path, unless its file name and the
/// folder holding it alone are longer: as much as a folder line of the dialog, two lines
/// of its list.
pub const MAX_DATABASE_PATH_CHARS: usize = 56;

/// The fewest labels a cut host keeps at its right: enough for a registrable domain under
/// a two-label suffix such as `co.uk`.
const MIN_KEPT_HOST_LABELS: usize = 3;

/// The fewest grapheme clusters a cut keeps of the part it shortens.
const MIN_KEPT_GRAPHEMES: usize = 8;

/// The ellipsis that stands for what a cut left out.
const ELLIPSIS: char = '\u{2026}';

/// How much of a value to show, ordered from the least shown to the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fit {
    /// Shortened to fit a dialog's line, as the module docs say.
    Cut,
    /// Every character the connection or the file uses, for the audit log, and for two
    /// sources whose cut words read alike.
    Whole,
    /// The value as the configuration writes it, every character outside printable ASCII
    /// spelled as `\u{200b}`: for two sources whose whole words still read alike, such as
    /// two paths apart only in a hidden character or a look-alike letter. Two values that
    /// differ always read apart in this form: a backslash that opens what reads as a code
    /// is spelled as `\u{5c}` too.
    Spelled,
}

/// How two sources whose identities differ are shown side by side, `first_words` and
/// `second_words` giving each one's words at a [`Fit`]: cut when the cut words read apart,
/// else whole, else spelled. Two spelled sources of different kinds can still read alike,
/// such as a database path written as a server and an account; then each identity itself
/// is shown spelled, kind first. Two identities that differ therefore always read apart,
/// and the user never approves one for text that cannot be told from the other.
#[must_use]
pub fn shown_apart(
    (first_identity, first_words): (&str, impl Fn(Fit) -> String),
    (second_identity, second_words): (&str, impl Fn(Fit) -> String),
) -> (String, String) {
    for fit in [Fit::Cut, Fit::Whole, Fit::Spelled] {
        let pair = (first_words(fit), second_words(fit));
        if !might_read_alike(&pair.0, &pair.1) {
            return pair;
        }
    }
    (spelled(first_identity), spelled(second_identity))
}

/// Whether `first` and `second` may look the same to a reader: equal once the characters
/// that hide or reorder text are left out, with any character outside ASCII matching any
/// other, since a Cyrillic `а` and a Latin `a` differ only in their code. Two ASCII texts
/// read alike only when equal; a [`Fit::Spelled`] text is ASCII.
#[must_use]
pub fn might_read_alike(first: &str, second: &str) -> bool {
    let shape = |text: &str| -> Vec<Option<char>> {
        without_disguises(text)
            .chars()
            .map(|character| character.is_ascii().then_some(character))
            .collect()
    };
    let (first, second) = (shape(first), shape(second));
    first.len() == second.len()
        && first.iter().zip(&second).all(|pair| match pair {
            (Some(one), Some(other)) => one == other,
            _ => true,
        })
}

/// The ASCII form of `host`, a name the configuration wrote: an internationalized name in
/// Punycode (`xn--…`), in lower case, as a resolver looks it up. `None` for a name that is
/// not a valid host, such as one that maps to a character URLs forbid (a fullwidth `＠` is
/// an `@`). An IPv6 literal in brackets is not a name; it is left to the caller.
///
/// The vault's connection takes its host from here too, from the same characters, so the
/// host a dialog shows is the host it reaches.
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
pub fn bitwarden_source_words(server: &str, email: Option<&str>, fit: Fit) -> String {
    let server = server_words(server, fit);
    match email.filter(|email| !email.is_empty()) {
        Some(email) => format!("{server} ({})", email_words(email, fit)),
        None => server,
    }
}

/// An account's email, cleaned, and cut in the part before its `@`.
#[must_use]
pub fn email_words(email: &str, fit: Fit) -> String {
    if fit == Fit::Spelled {
        return spelled(email);
    }
    let email = without_disguises(email);
    if fit == Fit::Whole || email.chars().count() <= MAX_EMAIL_CHARS {
        return email;
    }
    let Some((local, domain)) = email.rsplit_once('@') else {
        return elide_middle(&email, MAX_EMAIL_CHARS);
    };
    // The domain and the `@` stay whole; the ellipsis takes one more character.
    let room = MAX_EMAIL_CHARS.saturating_sub(domain.chars().count() + 2);
    format!("{}@{}", elide_middle(local, room.max(MIN_KEPT_GRAPHEMES) + 1), isolated(domain))
}

/// A KeePass database's path as the configuration writes it, cleaned, and cut in the
/// folders above the one holding the file.
#[must_use]
pub fn database_words(path: &str, fit: Fit) -> String {
    if fit == Fit::Spelled {
        return spelled(path);
    }
    let path = without_disguises(path);
    if fit == Fit::Whole || path.chars().count() <= MAX_DATABASE_PATH_CHARS {
        return path;
    }
    // The file name and its folder: from the separator before the folder to the end.
    let separators: Vec<usize> = path.match_indices(['/', '\\']).map(|(at, _)| at).collect();
    let Some(&tail_start) = separators.len().checked_sub(2).and_then(|at| separators.get(at))
    else {
        return elide_middle(&path, MAX_DATABASE_PATH_CHARS);
    };
    let (folders, tail) = path.split_at(tail_start);
    let room = MAX_DATABASE_PATH_CHARS.saturating_sub(tail.chars().count());
    format!("{}{}", elide_middle(folders, room.max(MIN_KEPT_GRAPHEMES)), isolated(tail))
}

/// A server's base URL as it is reached: see the module docs. A value that is not a URL,
/// which the configuration refuses, is shown cleaned, and cut in its middle.
#[must_use]
pub fn server_words(server: &str, fit: Fit) -> String {
    if fit == Fit::Spelled {
        return spelled(server);
    }
    let Some((scheme, rest)) = server.split_once("://") else {
        let cleaned = without_disguises(server);
        return match fit {
            Fit::Cut => elide_middle(&cleaned, MAX_HOST_CHARS + MAX_SERVER_PATH_CHARS),
            Fit::Whole | Fit::Spelled => cleaned,
        };
    };
    let scheme = without_disguises(scheme).to_ascii_lowercase();
    let rest = rest.trim_end_matches('/');
    let (authority, path) = rest.find('/').map_or((rest, ""), |slash| rest.split_at(slash));
    let (host, port) = split_authority(authority);
    let host = shown_host(host);
    let host = match fit {
        Fit::Cut => cut_host(&host),
        Fit::Whole | Fit::Spelled => host,
    };
    let default_port = match scheme.as_str() {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    let port = port
        .map(without_disguises)
        .filter(|port| !port.is_empty() && port.parse::<u16>().ok() != default_port);
    let address = match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    };
    let scheme = if scheme == "https" { String::new() } else { format!("{scheme}://") };
    let path = without_disguises(path);
    let path = match fit {
        Fit::Cut => elide_middle(&path, MAX_SERVER_PATH_CHARS),
        Fit::Whole | Fit::Spelled => path,
    };
    format!("{scheme}{address}{path}")
}

/// The host and the port of `authority`, `host[:port]`. An IPv6 literal keeps its
/// brackets; its colons are not the port's.
fn split_authority(authority: &str) -> (&str, Option<&str>) {
    if authority.starts_with('[') {
        return match authority.find(']') {
            Some(end) => {
                let (host, after) = authority.split_at(end + 1);
                (host, after.strip_prefix(':'))
            }
            None => (authority, None),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    }
}

/// `host` as the connection reaches it, from the characters the file wrote: the ASCII form
/// [`ascii_host`] gives, the one the vault's connection takes. An IPv6 literal and a name
/// with no ASCII form, which the configuration refuses but an older baseline may still
/// record, are shown in lower case with every character outside ASCII spelled out.
fn shown_host(host: &str) -> String {
    if host.starts_with('[') {
        return spelled_out(host);
    }
    ascii_host(host).unwrap_or_else(|| spelled_out(host))
}

/// `host` with labels cut from its left until it fits [`MAX_HOST_CHARS`], keeping at least
/// [`MIN_KEPT_HOST_LABELS`]: `…secure.zz.example.com`. Whole when those do not fit, and
/// for an IPv6 literal, which has no labels.
fn cut_host(host: &str) -> String {
    let labels: Vec<&str> = host.split('.').collect();
    // An empty label, as after a trailing dot or in `a..b`, is no part of a registrable
    // domain: counted among the kept ones it would leave `…co.uk.` alone. Such a host is
    // shown whole.
    if host.len() <= MAX_HOST_CHARS || host.starts_with('[') || labels.contains(&"") {
        return host.to_owned();
    }
    // The most labels from the right that fit beside the ellipsis, dropping one at least.
    for kept in (MIN_KEPT_HOST_LABELS..labels.len()).rev() {
        let suffix = labels.get(labels.len() - kept..).unwrap_or_default().join(".");
        if suffix.len() < MAX_HOST_CHARS {
            return format!("{ELLIPSIS}{suffix}");
        }
    }
    host.to_owned()
}

/// `text` exactly as written, with every character outside printable ASCII spelled as
/// `\u{200b}`, the form of [`Fit::Spelled`]. A backslash that a `u{` follows is spelled
/// too (`\u{5c}`), so a value that writes `\u{200b}` itself never reads as one holding a
/// zero-width space: two texts that differ always read apart. Any other backslash, such
/// as a Windows path's, stays as it is.
fn spelled(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        let escape_opens = character == '\\' && characters.peek() == Some(&'u') && {
            let mut after = characters.clone();
            after.next();
            after.next() == Some('{')
        };
        if (' '..='~').contains(&character) && !escape_opens {
            shown.push(character);
        } else {
            shown.extend(character.escape_unicode());
        }
    }
    shown
}

/// `host` in lower case with each character outside ASCII spelled as `\u{430}`, and the
/// characters that hide or reorder text left out.
fn spelled_out(host: &str) -> String {
    without_disguises(host)
        .chars()
        .map(|character| {
            if character.is_ascii() {
                character.to_ascii_lowercase().to_string()
            } else {
                character.escape_unicode().to_string()
            }
        })
        .collect()
}

/// `text` cut to `max_graphemes` grapheme clusters by putting an ellipsis in place of its
/// middle, so both its start and its end stay. Each end sits in a directional isolate, so
/// a right-to-left run in one cannot move across the ellipsis. Text that fits is returned
/// as it is.
#[must_use]
pub fn elide_middle(text: &str, max_graphemes: usize) -> String {
    let graphemes: Vec<&str> = text.graphemes(true).collect();
    if graphemes.len() <= max_graphemes {
        return text.to_owned();
    }
    let kept = max_graphemes.saturating_sub(1);
    let head = kept.div_ceil(2);
    let tail = kept - head;
    // Both bounds are under the count, which is more than `max_graphemes`.
    let start = graphemes.get(..head).unwrap_or_default().concat();
    let end = graphemes.get(graphemes.len() - tail..).unwrap_or_default().concat();
    format!("{}{ELLIPSIS}{}", isolated(&start), isolated(&end))
}

/// `text` in a first-strong isolate (U+2068 … U+2069), or nothing for no text.
fn isolated(text: &str) -> String {
    if text.is_empty() { String::new() } else { format!("\u{2068}{text}\u{2069}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text` without the directional isolates a cut puts around what it keeps.
    fn plain(text: &str) -> String {
        text.replace(['\u{2068}', '\u{2069}'], "")
    }

    #[test]
    fn a_homoglyph_host_is_shown_in_its_ascii_form() {
        // `vаult` with a Cyrillic `а` (U+0430): shown as the name a resolver looks up.
        let shown = server_words("https://v\u{430}ult.example.com", Fit::Cut);
        assert!(
            shown.starts_with("xn--") && shown.ends_with(".example.com") && shown.is_ascii(),
            "(homoglyph host): expected xn--….example.com | received: {shown}"
        );
        assert_eq!(shown, "xn--vult-53d.example.com");
        assert_eq!(server_words("https://B\u{fc}cher.Example", Fit::Cut), "xn--bcher-kva.example");
        assert_eq!(
            ascii_host("v\u{430}ult.example.com").as_deref(),
            Some("xn--vult-53d.example.com")
        );
    }

    /// Review of #339, P1-b: a joiner the IDN mapping keeps is part of the name the
    /// connection looks up, so the shown host is taken with it, not after it is dropped.
    #[test]
    fn a_joiner_the_name_keeps_is_in_the_host_shown() {
        // Devanagari `क्‍ष` with a zero-width joiner after the virama, and Persian
        // `می‌خواهم` with a zero-width non-joiner: both valid joiners in a domain name.
        for host in [
            "\u{915}\u{94d}\u{200d}\u{937}.example",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}.example",
        ] {
            let joined = ascii_host(host).expect("(joined host): expected an ASCII form");
            let dropped = ascii_host(&without_disguises(host))
                .expect("(host without the joiner): expected an ASCII form");
            assert_ne!(joined, dropped, "(host {host:?}): expected the joiner to change the name");
            assert_eq!(
                server_words(&format!("https://{host}"), Fit::Whole),
                joined,
                "(host {host:?}): expected the name with its joiner"
            );
        }
    }

    #[test]
    fn a_host_with_no_ascii_form_is_not_a_host() {
        // A fullwidth `＠` maps to `@`, which no host may hold; a lone space is no name.
        for host in ["vault\u{ff20}evil.example", "vault example.com", ""] {
            assert_eq!(ascii_host(host), None, "(host {host:?}): expected no ASCII form");
        }
        // Spelled out, never shown as written.
        assert_eq!(
            server_words("https://V\u{430}ult\u{ff20}evil.example", Fit::Cut),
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
            assert_eq!(server_words(server, Fit::Cut), expected, "(server {server:?})");
        }
    }

    /// Review of #339, P1-a: a host loses labels at its left only, so two hosts whose
    /// registrable domains differ never read alike.
    #[test]
    fn a_long_host_keeps_its_right_labels_whole() {
        let real = server_words("https://vault.eu-west.secure.bigcorp-cloud.com", Fit::Cut);
        let forged = server_words("https://vault.eu-west.secure.zz.xgcorp-cloud.com", Fit::Cut);
        assert_eq!(real, "\u{2026}secure.bigcorp-cloud.com");
        assert_eq!(forged, "\u{2026}secure.zz.xgcorp-cloud.com");
        let port = server_words("https://vault.eu-west.secure.bigcorp-cloud.com:8443", Fit::Cut);
        assert_eq!(port, "\u{2026}secure.bigcorp-cloud.com:8443");
        // Three labels too long to fit are shown whole, never cut inside.
        let long = format!("vault.{}.attacker.net", "x".repeat(80));
        assert_eq!(server_words(&format!("https://{long}"), Fit::Cut), long);
        let host = format!("vault.example.com.{}.attacker.net", "x".repeat(15));
        assert_eq!(
            server_words(&format!("https://{host}"), Fit::Cut),
            format!("\u{2026}{}.attacker.net", "x".repeat(15))
        );
        assert_eq!(server_words(&format!("https://{host}"), Fit::Whole), host);
    }

    #[test]
    fn a_long_server_path_keeps_both_ends() {
        let path = format!("/{}/bitwarden", "prefix".repeat(10));
        let shown = server_words(&format!("https://vault.example.com{path}"), Fit::Cut);
        assert_eq!(plain(&shown), "vault.example.com/prefi\u{2026}arden");
        let whole = server_words(&format!("https://vault.example.com{path}"), Fit::Whole);
        assert_eq!(whole, format!("vault.example.com{path}"));
    }

    /// Review of #339, P1-a: an email keeps its domain whole and loses the middle of the
    /// part before the `@`.
    #[test]
    fn a_long_email_keeps_its_domain() {
        let email = format!("ana.{}@example.com", "a".repeat(60));
        let shown = email_words(&email, Fit::Cut);
        assert_eq!(plain(&shown), "ana.aaaaaa\u{2026}aaaaaaaaa@example.com");
        assert_eq!(plain(&shown).chars().count(), MAX_EMAIL_CHARS);
        let domain = format!("{}.example.com", "d".repeat(40));
        let shown = email_words(&format!("{}@{domain}", "a".repeat(30)), Fit::Cut);
        assert!(
            plain(&shown).ends_with(&format!("@{domain}")),
            "(long domain): expected it whole | received: {shown}"
        );
        assert_eq!(email_words(&email, Fit::Whole), email);
        assert_eq!(
            plain(&bitwarden_source_words("https://vault.example.com", Some(&email), Fit::Cut)),
            "vault.example.com (ana.aaaaaa\u{2026}aaaaaaaaa@example.com)"
        );
    }

    /// Review of #339, P1-a: a database path keeps its file name and the folder holding it.
    #[test]
    fn a_long_database_path_keeps_its_file_and_folder() {
        let database = format!("/home/ana/{}work/vault.kdbx", "folder/".repeat(20));
        let shown = plain(&database_words(&database, Fit::Cut));
        assert_eq!(shown.chars().count(), MAX_DATABASE_PATH_CHARS);
        assert!(
            shown.starts_with("/home/ana/fold") && shown.ends_with("/work/vault.kdbx"),
            "(long database path): expected its start, folder and file | received: {shown}"
        );
        let deep = format!("C:\\{}\\{}\\vault.kdbx", "a".repeat(10), "b".repeat(70));
        let shown = plain(&database_words(&deep, Fit::Cut));
        assert!(
            shown.ends_with(&format!("\\{}\\vault.kdbx", "b".repeat(70))),
            "(long folder): expected the folder whole | received: {shown}"
        );
        assert_eq!(database_words(&database, Fit::Whole), database);
    }

    /// Review of #339, P3: a cut falls between grapheme clusters, and each kept end is
    /// isolated from the other, so a right-to-left run cannot swap them.
    #[test]
    fn a_cut_keeps_whole_graphemes_in_isolates() {
        // `é` written as `e` and a combining acute accent: one grapheme, two characters.
        let text = "e\u{301}".repeat(10);
        let shown = elide_middle(&text, 5);
        assert_eq!(
            shown,
            "\u{2068}e\u{301}e\u{301}\u{2069}\u{2026}\u{2068}e\u{301}e\u{301}\u{2069}"
        );
        let hebrew = "\u{5d0}\u{5d1}\u{5d2}\u{5d3}\u{5d4}\u{5d5}\u{5d6}";
        assert_eq!(
            elide_middle(hebrew, 5),
            "\u{2068}\u{5d0}\u{5d1}\u{2069}\u{2026}\u{2068}\u{5d5}\u{5d6}\u{2069}"
        );
    }

    #[test]
    fn the_account_follows_the_server_and_disguises_are_left_out() {
        assert_eq!(email_words("ana@example.com", Fit::Cut), "ana@example.com");
        assert_eq!(
            bitwarden_source_words("https://vault.example.com", Some("ana@example.com"), Fit::Cut),
            "vault.example.com (ana@example.com)"
        );
        assert_eq!(
            bitwarden_source_words("https://vault.example.com", None, Fit::Cut),
            "vault.example.com"
        );
        assert_eq!(
            bitwarden_source_words("https://vault.example.com", Some(""), Fit::Cut),
            "vault.example.com"
        );
        assert_eq!(
            bitwarden_source_words(
                "https://vault.example.com/\u{202e}moc",
                Some("ana\u{200b}@x"),
                Fit::Cut
            ),
            "vault.example.com/moc (ana@x)"
        );
        assert_eq!(database_words("~/my\u{202e}vault.kdbx\n", Fit::Cut), "~/myvault.kdbx");
        assert_eq!(server_words("not a url", Fit::Cut), "not a url");
    }

    #[test]
    fn elide_middle_keeps_text_that_fits_and_cuts_to_the_bound() {
        assert_eq!(elide_middle("short", 5), "short");
        assert_eq!(plain(&elide_middle("abcdefghij", 5)), "ab\u{2026}ij");
        assert_eq!(plain(&elide_middle("abcdefghij", 6)), "abc\u{2026}ij");
        assert_eq!(elide_middle("abcdef", 1), "\u{2026}");
        assert_eq!(
            plain(&elide_middle("\u{65e5}\u{672c}\u{8a9e}\u{6587}", 3)),
            "\u{65e5}\u{2026}\u{6587}"
        );
    }

    #[test]
    fn isolated_wraps_text_and_leaves_nothing_alone() {
        assert_eq!(isolated("abc"), "\u{2068}abc\u{2069}");
        assert_eq!(isolated(""), "");
    }

    /// Second review of #339, P2-a: an empty label is not one of the three kept, so a
    /// host with one is shown whole rather than as `…co.uk.`.
    #[test]
    fn a_host_with_an_empty_label_is_shown_whole() {
        let trailing = format!("vault.{}.co.uk.", "x".repeat(29));
        assert_eq!(server_words(&format!("https://{trailing}"), Fit::Cut), trailing);
        let doubled = format!("vault.example.{}..co.uk", "x".repeat(29));
        assert_eq!(server_words(&format!("https://{doubled}"), Fit::Cut), doubled);
    }

    /// Second review of #339, P2-b: spelled out, every character outside printable ASCII
    /// shows as its code, and so does a backslash that opens what reads as one; any other
    /// backslash stays.
    #[test]
    fn spelled_shows_every_hidden_or_foreign_character_by_its_code() {
        assert_eq!(spelled("~/vault\u{200b}.kdbx"), "~/vault\\u{200b}.kdbx");
        assert_eq!(spelled("\u{430}na@example.com"), "\\u{430}na@example.com");
        assert_eq!(spelled("C:\\Users\\ana\\v.kdbx"), "C:\\Users\\ana\\v.kdbx");
        assert_eq!(spelled("~/\\u{200b}.kdbx"), "~/\\u{5c}u{200b}.kdbx");
        assert_ne!(spelled("~/\\u{200b}.kdbx"), spelled("~/\u{200b}.kdbx"));
        assert_eq!(
            server_words("https://v\u{430}ult.example.com/", Fit::Spelled),
            "https://v\\u{430}ult.example.com/"
        );
    }

    #[test]
    fn texts_apart_only_in_hidden_or_foreign_characters_might_read_alike() {
        assert!(might_read_alike("~/vault.kdbx", "~/vault\u{200b}.kdbx"));
        assert!(might_read_alike("~/vault.kdbx", "~/v\u{430}ult.kdbx"));
        assert!(might_read_alike("a\u{2026}b", "a\u{2026}b"));
        assert!(!might_read_alike("~/vault.kdbx", "~/vault2.kdbx"));
        assert!(!might_read_alike("~/Vault.kdbx", "~/vault.kdbx"));
        assert!(!might_read_alike("~/vault\\u{200b}.kdbx", "~/vault.kdbx"));
    }

    /// Second review of #339, P2-b: two sources are shown cut, else whole, else spelled out,
    /// else as their identities spelled out, whichever first reads apart.
    #[test]
    fn two_sources_are_shown_at_the_first_fit_that_reads_apart() {
        let database = |path: &'static str| (path, move |fit| database_words(path, fit));
        assert_eq!(
            shown_apart(database("~/work.kdbx"), database("~/other.kdbx")),
            ("~/work.kdbx".to_owned(), "~/other.kdbx".to_owned())
        );
        assert_eq!(
            shown_apart(database("~/vault.kdbx"), database("~/v\u{430}ult.kdbx")),
            ("~/vault.kdbx".to_owned(), "~/v\\u{430}ult.kdbx".to_owned())
        );
        let long = |middle: &'static str| {
            let path: &'static str = Box::leak(
                format!("/home/ana/{}{middle}{}/vault.kdbx", "a/".repeat(20), "b/".repeat(20))
                    .into_boxed_str(),
            );
            database(path)
        };
        let (first, second) = shown_apart(long("x"), long("y"));
        assert!(
            first.contains("/x") && second.contains("/y") && !first.contains('\u{2026}'),
            "(paths apart in the cut middle): expected them whole | received: {first} / {second}"
        );
        // Words that still read alike spelled out: the identities, kind first.
        let same = |identity: &'static str| (identity, |_| "~/v.kdbx".to_owned());
        assert_eq!(
            shown_apart(same("keepass ~/v.kdbx"), same("bitwarden https://v ")),
            ("keepass ~/v.kdbx".to_owned(), "bitwarden https://v ".to_owned())
        );
    }
}
