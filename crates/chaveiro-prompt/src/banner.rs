// SPDX-License-Identifier: GPL-3.0-or-later

//! The words of the banner the dialog turns into while Windows Hello is up.
//!
//! The Windows Hello prompt carries no message, so it cannot say who asked or why. The
//! dialog shrinks to a strip over the top of the screen and says it for the prompt: what
//! Windows Hello is about to approve, and for which program. It is a cue for the user, not
//! a security boundary: any program of the same user can draw a strip like it. A prompt
//! with no such strip above it was not asked for by chaveiro.
//!
//! [`text`] builds one line that fits [`MAX_COLUMNS`]. The cutting is done here, in Rust,
//! with the same column counts the rest of the dialog's text uses, and never by a Slint text
//! that reads its own width.

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_prompt_proto::{Action, Origin, PromptRequest, QuickUnlockMode};

use crate::view::{elide_keeping_end, program_name, width_of};

/// The most columns the banner's line takes, where a narrow character takes one and a wide
/// one two. The widest banner fits this many with room to spare in the fonts the dialog
/// uses; the headless tests measure it.
pub const MAX_COLUMNS: usize = 104;

/// The fewest columns a line is cut to, however narrow the display: enough for the lead and
/// the verb.
pub const MIN_COLUMNS: usize = 32;

/// The most columns a program's name keeps before the line is measured: a program named at
/// length is a name to recognise, not to read whole.
const PROGRAM_COLUMNS: usize = 24;

/// The most columns a host's name keeps before the line is measured.
const HOST_COLUMNS: usize = 32;

/// A name shrinks to this many columns at the least when the line is still too long.
const SMALLEST_NAME_COLUMNS: usize = 8;

/// Who speaks, at the start of every line: two product names, which stay as they are in
/// every language. The words that follow carry the verb.
const LEAD: &str = "chaveiro \u{b7} Windows Hello ";

/// What the user does to leave Windows Hello for the password, as the last part of the line.
fn cancel_for_password() -> String {
    format!(" \u{b7} {}", tr!("Cancel it to type the password"))
}

/// What the user does to leave Windows Hello while turning quick unlock on, where the
/// password is typed already.
fn cancel_to_go_back() -> String {
    format!(" \u{b7} {}", tr!("Cancel it to go back"))
}

/// A part of the line: words that stay, or a name that gives way when the line is too long.
#[derive(Debug, Clone)]
enum Piece {
    Words(String),
    Name { full: String, limit: usize },
}

impl Piece {
    fn words(text: impl Into<String>) -> Self {
        Self::Words(text.into())
    }

    /// A name from the request, which the program or the host chose and so may hide or
    /// reorder what it shows: it is cleaned of that, and never keeps more than `limit`
    /// columns. `None` for a name with nothing left to show.
    fn name(text: &str, limit: usize) -> Option<Self> {
        let full = without_disguises(text).trim().to_owned();
        (!full.is_empty()).then_some(Self::Name { full, limit })
    }

    fn shown(&self) -> String {
        match self {
            Self::Words(words) => words.clone(),
            Self::Name { full, limit } => elide_keeping_end(full, *limit),
        }
    }

    fn width(&self) -> usize {
        width_of(&self.shown())
    }
}

/// The line Windows Hello's prompt gets above it, for `request` and the check that
/// `mode` says it runs.
///
/// "chaveiro · Windows Hello unlocks the vault for git signing (ssh-keygen) · Cancel it to
/// type the password". When that is longer than [`MAX_COLUMNS`] it first loses the last
/// part, then the names shrink (the widest first), and only then is the end of the line
/// cut.
#[must_use]
pub fn text(request: &PromptRequest, mode: QuickUnlockMode) -> String {
    text_within(request, mode, MAX_COLUMNS)
}

/// Like [`text`], for a strip that holds `columns` columns, such as one on a narrow
/// display: never more than [`MAX_COLUMNS`], never fewer than [`MIN_COLUMNS`].
#[must_use]
pub fn text_within(request: &PromptRequest, mode: QuickUnlockMode, columns: usize) -> String {
    let columns = columns.clamp(MIN_COLUMNS, MAX_COLUMNS);
    let cancel = match mode {
        // The banner is Windows Hello's: a check the daemon runs is never shown through it.
        QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon => cancel_for_password(),
        QuickUnlockMode::Enrol => cancel_to_go_back(),
    };
    let mut pieces = about(request, mode);
    let mut with_cancel = pieces.clone();
    with_cancel.push(Piece::words(cancel));
    if total_width(&with_cancel) <= columns {
        return join(&with_cancel);
    }
    if total_width(&pieces) <= columns {
        return join(&pieces);
    }
    shrink_names(&mut pieces, columns);
    cut_end(&join(&pieces), columns)
}

/// What the line says before its last part: Windows Hello, what it does, for which program.
fn about(request: &PromptRequest, mode: QuickUnlockMode) -> Vec<Piece> {
    let mut pieces = vec![Piece::words(LEAD)];
    match mode {
        QuickUnlockMode::Enrol => pieces.push(Piece::words(tr!("turns on quick unlock"))),
        QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon => {
            pieces.extend(unlock_purpose(&request.action));
        }
    }
    let requester = requester(request);
    if !requester.is_empty() {
        pieces.push(Piece::words(" ("));
        pieces.extend(requester);
        pieces.push(Piece::words(")"));
    }
    pieces
}

/// Where a name goes in a message that carries one: the message is worded with this in
/// place of the name, then cut in two around it, since the words that follow a name differ
/// between languages.
const NAME_MARK: &str = "\u{1}";

/// The pieces of `text`, a message that holds [`NAME_MARK`], with `name` in its place.
fn around_name(text: &str, name: Piece) -> Vec<Piece> {
    let Some((before, after)) = text.split_once(NAME_MARK) else {
        return vec![Piece::words(text)];
    };
    let mut pieces = Vec::new();
    if !before.is_empty() {
        pieces.push(Piece::words(before));
    }
    pieces.push(name);
    if !after.is_empty() {
        pieces.push(Piece::words(after));
    }
    pieces
}

/// What an unlock with Windows Hello is for: the vault alone, or the vault for the use of a
/// key.
fn unlock_purpose(action: &Action) -> Vec<Piece> {
    let words = |text: &str| vec![Piece::words(text)];
    match action {
        Action::SshLogin { host, .. } => {
            match host.as_deref().and_then(|name| Piece::name(name, HOST_COLUMNS)) {
                Some(host) => around_name(
                    &tr!("unlocks the vault for an SSH login to {host}", host = NAME_MARK),
                    host,
                ),
                None => words(tr!("unlocks the vault for an SSH login")),
            }
        }
        Action::SshSignature { namespace } => match namespace.as_str() {
            "git" => words(tr!("unlocks the vault for git signing")),
            "file" => words(tr!("unlocks the vault for file signing")),
            _ => words(tr!("unlocks the vault for signing")),
        },
        Action::SshUnrecognized => words(tr!("unlocks the vault for signing")),
        _ => words(tr!("unlocks the vault")),
    }
}

/// Who asked: the program, or for a request another machine forwarded, that machine, since
/// the local process only carries it and its name says nothing about who asked. Empty when
/// the request does not say.
fn requester(request: &PromptRequest) -> Vec<Piece> {
    match &request.origin {
        Origin::Forwarded { host, .. } => {
            match host.as_deref().and_then(|name| Piece::name(name, HOST_COLUMNS)) {
                Some(host) => around_name(&tr!("forwarded from {host}", host = NAME_MARK), host),
                None => vec![Piece::words(tr!("forwarded from an unknown host"))],
            }
        }
        Origin::Local | Origin::Wsl { .. } | Origin::Container { .. } | Origin::Unknown => request
            .process
            .as_ref()
            .and_then(|process| Piece::name(program_name(&process.name), PROGRAM_COLUMNS))
            .into_iter()
            .collect(),
    }
}

fn join(pieces: &[Piece]) -> String {
    pieces.iter().map(Piece::shown).collect()
}

fn total_width(pieces: &[Piece]) -> usize {
    pieces.iter().map(Piece::width).sum()
}

/// Shrinks the names of `pieces`, the widest first, until the line fits `max` columns or
/// every name is down to [`SMALLEST_NAME_COLUMNS`].
fn shrink_names(pieces: &mut [Piece], max: usize) {
    while total_width(pieces) > max {
        // The widest name that can still give a column.
        let widest = pieces
            .iter()
            .enumerate()
            .filter(|(_, piece)| {
                matches!(piece, Piece::Name { .. }) && piece.width() > SMALLEST_NAME_COLUMNS
            })
            .max_by_key(|(_, piece)| piece.width())
            .map(|(index, piece)| (index, piece.width()));
        let Some((index, shown)) = widest else { return };
        if let Some(Piece::Name { limit, .. }) = pieces.get_mut(index) {
            // One column off what it shows now, which may be less than its limit.
            *limit = shown.saturating_sub(1).max(SMALLEST_NAME_COLUMNS);
        }
    }
}

/// `text` cut to `max` columns, with an ellipsis in place of its end.
fn cut_end(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_owned();
    }
    let mut kept = String::new();
    let mut columns = 0;
    for character in text.chars() {
        let wide = width_of(character.encode_utf8(&mut [0; 4]));
        // One column stays free for the ellipsis.
        if columns + wide + 1 > max {
            break;
        }
        kept.push(character);
        columns += wide;
    }
    kept.push('\u{2026}');
    kept
}

#[cfg(test)]
mod tests {
    use chaveiro_i18n::Language;
    use chaveiro_prompt_proto::{Ask, KeySource, PROTOCOL_VERSION, Process, Subject};

    use super::*;

    /// The longest line the banner may show, as a number to compare with.
    const LIMIT: usize = MAX_COLUMNS;

    fn request(action: Action, origin: Origin, program: Option<&str>) -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "banner-1".into(),
            ask: Ask::Confirm,
            subject: Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::Vault,
            },
            action,
            origin,
            process: program.map(|name| Process {
                pid: 500,
                name: name.into(),
                executable: None,
                ancestors: Vec::new(),
                working_directory: None,
            }),
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            timeout_ms: 60_000,
            sign_session: None,
        }
    }

    fn signature(namespace: &str, program: Option<&str>) -> PromptRequest {
        request(Action::SshSignature { namespace: namespace.into() }, Origin::Local, program)
    }

    fn login(host: Option<&str>, program: Option<&str>) -> PromptRequest {
        let action = Action::SshLogin {
            user: "git".into(),
            host: host.map(str::to_owned),
            host_key_fingerprint: None,
            certificate: None,
        };
        request(action, Origin::Local, program)
    }

    fn unlock_text(request: &PromptRequest) -> String {
        text(request, QuickUnlockMode::Unlock)
    }

    #[test]
    fn a_narrow_strip_gets_a_line_cut_to_its_columns_within_the_limits() {
        let request = signature("git", Some("ssh-keygen.exe"));
        let whole = unlock_text(&request);
        assert_eq!(
            text_within(&request, QuickUnlockMode::Unlock, MAX_COLUMNS + 50),
            whole,
            "(more columns than the limit): expected the line of the limit"
        );
        for columns in [MIN_COLUMNS, 40, 64, 80] {
            let line = text_within(&request, QuickUnlockMode::Unlock, columns);
            assert!(
                width_of(&line) <= columns,
                "(strip of {columns} columns): expected a line of at most that many | received: \
                 {} columns, {line:?}",
                width_of(&line)
            );
        }
        // Fewer columns than the floor are cut to the floor, not to nothing.
        let floor = text_within(&request, QuickUnlockMode::Unlock, 3);
        assert!(
            width_of(&floor) <= MIN_COLUMNS && width_of(&floor) > 3,
            "(strip of 3 columns): expected a line of the floor, {MIN_COLUMNS} columns | \
             received: {floor:?}"
        );
    }

    #[test]
    fn a_git_signature_reads_as_the_example_of_the_brief() {
        assert_eq!(
            unlock_text(&signature("git", Some("ssh-keygen.exe"))),
            "chaveiro \u{b7} Windows Hello unlocks the vault for git signing (ssh-keygen) \u{b7} \
             Cancel it to type the password",
            "(git signature from ssh-keygen.exe)"
        );
    }

    #[test]
    fn each_action_names_what_windows_hello_approves() {
        let cases = [
            (
                "a vault unlock",
                request(Action::Unlock, Origin::Local, Some("chaveiro.exe")),
                "unlocks the vault (chaveiro)",
            ),
            (
                "an SSH login to a host",
                login(Some("github.com"), Some("ssh.exe")),
                "unlocks the vault for an SSH login to github.com (ssh)",
            ),
            (
                "an SSH login to a server with no name",
                login(None, Some("ssh.exe")),
                "unlocks the vault for an SSH login (ssh)",
            ),
            (
                "a file signature",
                signature("file", Some("ssh-keygen.exe")),
                "unlocks the vault for file signing (ssh-keygen)",
            ),
            (
                "a signature for another namespace",
                signature("mail", Some("ssh-keygen.exe")),
                "unlocks the vault for signing (ssh-keygen)",
            ),
            (
                "unrecognized data",
                request(Action::SshUnrecognized, Origin::Local, Some("tool")),
                "unlocks the vault for signing (tool)",
            ),
            (
                "an action with no key of its own",
                request(Action::Reveal, Origin::Local, Some("chaveiro.exe")),
                "unlocks the vault (chaveiro)",
            ),
        ];
        for (what, request, expected) in cases {
            let line = unlock_text(&request);
            let cancel = cancel_for_password();
            let expected = format!(
                "chaveiro \u{b7} Windows Hello {expected}{}",
                // Only a line that has room says how to leave Windows Hello.
                if width_of(&format!("chaveiro \u{b7} Windows Hello {expected}{cancel}")) <= LIMIT {
                    cancel.as_str()
                } else {
                    ""
                }
            );
            assert_eq!(line, expected, "({what}): expected this line | received: {line:?}");
        }
    }

    #[test]
    fn turning_quick_unlock_on_says_so_and_how_to_go_back() {
        let enable = Action::EnableQuickUnlock {
            max_age_seconds: 1_209_600,
            password_after_restart: true,
            login_password: false,
        };
        let line =
            text(&request(enable, Origin::Local, Some("chaveiro-gui.exe")), QuickUnlockMode::Enrol);
        assert_eq!(
            line,
            "chaveiro \u{b7} Windows Hello turns on quick unlock (chaveiro-gui) \u{b7} Cancel it to go back"
        );
    }

    #[test]
    fn a_request_that_names_no_program_has_no_parentheses() {
        let line = unlock_text(&signature("git", None));
        assert_eq!(
            line,
            "chaveiro \u{b7} Windows Hello unlocks the vault for git signing \u{b7} Cancel it to type the password",
            "(request without a process)"
        );
    }

    #[test]
    fn a_forwarded_request_names_the_machine_that_asked_not_the_local_ssh() {
        let forwarded = |host: Option<&str>| Origin::Forwarded {
            host: host.map(str::to_owned),
            host_key_fingerprint: "SHA256:host".into(),
            through: Vec::new(),
        };
        let action = || Action::SshSignature { namespace: "git".into() };
        assert_eq!(
            unlock_text(&request(action(), forwarded(Some("build.example.com")), Some("ssh.exe"))),
            "chaveiro \u{b7} Windows Hello unlocks the vault for git signing (forwarded from build.example.com)",
            "(forwarded from a named host)"
        );
        assert_eq!(
            unlock_text(&request(action(), forwarded(None), Some("ssh.exe"))),
            "chaveiro \u{b7} Windows Hello unlocks the vault for git signing (forwarded from an unknown host)",
            "(forwarded from an unnamed host)"
        );
    }

    #[test]
    fn a_long_program_name_keeps_both_ends_and_the_line_loses_its_last_part() {
        let name = "a-very-long-program-name-that-keeps-going-and-going.exe";
        let line = unlock_text(&signature("git", Some(name)));
        assert!(
            line.contains('\u{2026}'),
            "(long program name): expected an ellipsis | received: {line:?}"
        );
        assert!(
            line.contains("(a-very-"),
            "(long program name): expected its start | received: {line:?}"
        );
        assert!(
            line.ends_with("going-and-going)"),
            "(long program name): expected its end | received: {line:?}"
        );
        assert!(
            !line.contains("Cancel"),
            "(long program name): expected the line to drop its last part | received: {line:?}"
        );
        assert!(
            width_of(&line) <= LIMIT,
            "(long program name): expected at most {LIMIT} columns | received: {}",
            width_of(&line)
        );
    }

    #[test]
    fn a_long_host_and_a_long_program_shrink_together_and_both_stay_named() {
        let host = "a-host-with-a-very-long-name.in.some.cluster.example.com";
        let program = "a-very-long-program-name-that-keeps-going-and-going.exe";
        let line = unlock_text(&login(Some(host), Some(program)));
        let columns = width_of(&line);
        assert!(
            columns <= LIMIT,
            "(long host and program): expected at most {LIMIT} columns | received: {columns} in {line:?}"
        );
        assert!(
            line.contains("a-host"),
            "(long host and program): expected the host's start | received: {line:?}"
        );
        assert!(
            line.contains("a-very"),
            "(long host and program): expected the program's start | received: {line:?}"
        );
        assert!(
            line.contains("example.com") || line.contains("e.com"),
            "(long host and program): expected the host's end | received: {line:?}"
        );
        assert!(
            line.ends_with(')'),
            "(long host and program): expected the program in parentheses to last | received: {line:?}"
        );
    }

    #[test]
    fn no_request_makes_a_line_wider_than_the_limit_or_more_than_one_line() {
        let wide = "\u{65e5}\u{672c}\u{8a9e}".repeat(40);
        let long = "x".repeat(300);
        let capitals = "W".repeat(60);
        let names = ["", "a", "ssh.exe", &long, &wide, &capitals, ".exe"];
        for language in Language::ALL {
            chaveiro_i18n::with_language(language, || {
                no_line_wider_than_the_limit(&names, &long, &wide, language);
            });
        }
    }

    /// Checks every request of the cases above in the language of the thread.
    fn no_line_wider_than_the_limit(names: &[&str], long: &str, wide: &str, language: Language) {
        for &program in names {
            for host in [None, Some(""), Some("h"), Some(long), Some(wide)] {
                for request in [
                    signature("git", Some(program)),
                    login(host, Some(program)),
                    request(Action::Unlock, Origin::Local, Some(program)),
                    request(
                        Action::SshUnrecognized,
                        Origin::Forwarded {
                            host: host.map(str::to_owned),
                            host_key_fingerprint: "SHA256:h".into(),
                            through: Vec::new(),
                        },
                        Some(program),
                    ),
                ] {
                    for mode in [QuickUnlockMode::Unlock, QuickUnlockMode::Enrol] {
                        let line = text(&request, mode);
                        assert!(
                            width_of(&line) <= LIMIT && !line.contains(['\n', '\r']),
                            "({}, program {program:.20?}, host {host:.20?}, {mode:?}): expected one line of at most {LIMIT} columns | received: {} columns, {line:?}",
                            language.tag(),
                            width_of(&line)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn the_line_is_worded_in_portuguese_and_still_fits_its_columns() {
        let forwarded = Origin::Forwarded {
            host: Some("build.example.com".into()),
            host_key_fingerprint: "SHA256:host".into(),
            through: Vec::new(),
        };
        let cases = [
            signature("git", Some("ssh-keygen.exe")),
            signature("file", Some("ssh-keygen.exe")),
            signature("mail", None),
            login(Some("github.com"), Some("ssh.exe")),
            login(None, Some("ssh.exe")),
            request(Action::Unlock, Origin::Local, Some("chaveiro.exe")),
            request(Action::SshUnrecognized, forwarded, Some("ssh.exe")),
        ];
        for request in &cases {
            for mode in [QuickUnlockMode::Unlock, QuickUnlockMode::Enrol] {
                let english =
                    chaveiro_i18n::with_language(Language::English, || text(request, mode));
                let portuguese =
                    chaveiro_i18n::with_language(Language::BrazilianPortuguese, || {
                        text(request, mode)
                    });
                assert_ne!(
                    english, portuguese,
                    "({mode:?}, {:?}): expected pt-BR to word the line | received: the English",
                    request.action
                );
                assert!(
                    width_of(&portuguese) <= LIMIT && !portuguese.contains(['\n', '\r']),
                    "({mode:?}, {:?}): expected one line of at most {LIMIT} columns | received: {} columns, {portuguese:?}",
                    request.action,
                    width_of(&portuguese)
                );
            }
        }
        let line = chaveiro_i18n::with_language(Language::BrazilianPortuguese, || {
            unlock_text(&signature("git", Some("ssh-keygen.exe")))
        });
        assert_eq!(
            line,
            "chaveiro \u{b7} Windows Hello desbloqueia o cofre para assinatura Git (ssh-keygen) \u{b7} Cancele e digite a senha",
            "(git signature from ssh-keygen.exe, pt-BR)"
        );
    }

    #[test]
    fn a_name_cannot_hide_or_reorder_the_line() {
        let sneaky = "ssh\u{202e}gnp.exe\nCancel";
        let line = unlock_text(&signature("git", Some(sneaky)));
        assert!(
            !line.contains(['\u{202e}', '\n']),
            "(program name with a bidi override and a line break): expected them gone | received: {line:?}"
        );
        // A name made only of such characters is no name.
        let nothing = unlock_text(&signature("git", Some("\u{200b}\u{202e}")));
        assert!(
            !nothing.contains('('),
            "(program name of hidden characters only): expected no parentheses | received: {nothing:?}"
        );
    }

    #[test]
    fn the_end_of_a_line_is_cut_at_a_character_boundary_within_the_columns() {
        assert_eq!(cut_end("short", 10), "short");
        assert_eq!(cut_end("abcdefghij", 6), "abcde\u{2026}");
        // A wide character that would cross the limit is left out.
        let cut = cut_end("ab\u{65e5}\u{672c}", 5);
        assert_eq!(cut, "ab\u{65e5}\u{2026}", "(wide characters at the limit)");
        assert!(width_of(&cut) <= 5);
    }

    #[test]
    fn shrinking_takes_columns_from_the_widest_name_first() {
        let mut pieces = vec![
            Piece::words("words "),
            Piece::name(&"h".repeat(30), 32).unwrap(),
            Piece::words(" and "),
            Piece::name(&"p".repeat(12), 24).unwrap(),
        ];
        let before = total_width(&pieces);
        shrink_names(&mut pieces, before - 6);
        let widths: Vec<usize> = pieces.iter().map(Piece::width).collect();
        assert_eq!(
            widths,
            [6, 24, 5, 12],
            "(widths of words, host, words, program after 6 columns went): expected the 30-column host to give them"
        );
        shrink_names(&mut pieces, 0);
        let floor: Vec<usize> = pieces.iter().map(Piece::width).collect();
        assert_eq!(
            floor,
            [6, SMALLEST_NAME_COLUMNS, 5, SMALLEST_NAME_COLUMNS],
            "(widths after shrinking as far as it goes): expected every name at its floor"
        );
    }
}
