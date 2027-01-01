// SPDX-License-Identifier: GPL-3.0-or-later

//! The lines of who asked: the computer, the process, its folder and the certificate of a
//! login, each cut to the width of the dialog.

use std::time::{SystemTime, UNIX_EPOCH};

use chaveiro_core::display_text::without_disguises;
use chaveiro_core::timestamp::local_time_words;
use chaveiro_i18n::tr;
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_prompt_proto::{LoginCertificate, Origin, Process};

use super::Fact;
use super::changes::elide_middle;

pub(super) fn origin_fact(origin: &Origin) -> Fact {
    let (value, caution) = match origin {
        Origin::Local => (tr!("This computer").to_owned(), false),
        Origin::Wsl { distribution: Some(distribution) } => {
            (format!("WSL \u{b7} {distribution}"), false)
        }
        Origin::Wsl { distribution: None } => ("WSL".to_owned(), false),
        Origin::Container { container, namespace } => (container_text(container, namespace), true),
        Origin::Forwarded { host, host_key_fingerprint, through } => {
            let host = host.as_deref().map_or_else(
                || tr!("Unknown host {fingerprint}", fingerprint = host_key_fingerprint),
                ToOwned::to_owned,
            );
            if through.is_empty() {
                (host, true)
            } else {
                (
                    tr!("{host}, through {chain}", host = host, chain = through.join(" \u{203a} ")),
                    true,
                )
            }
        }
        Origin::Unknown => (tr!("Unknown").to_owned(), true),
    };
    Fact { label: tr!("From"), value, caution }
}

/// What the dialog says of the container a request came from: its name and the namespace
/// that sets it apart, as far as the daemon could read them. The daemon cleans neither: they
/// are the runtime's name and the kernel's own text, with digits where an ID is.
fn container_text(container: &Option<String>, namespace: &Option<String>) -> String {
    match (container, namespace) {
        (Some(container), Some(namespace)) => {
            tr!(
                "Container \u{b7} {container} \u{b7} {namespace}",
                container = container,
                namespace = namespace
            )
        }
        (Some(only), None) | (None, Some(only)) => tr!("Container \u{b7} {only}", only = only),
        (None, None) => tr!("Container \u{b7} namespaces unreadable").to_owned(),
    }
}

/// How many programs of the chain that started the requester are named. The nearest ones
/// tell a login typed by hand from one started by an editor or a build; past them the
/// chain is the same terminal and shell every time.
const SHOWN_ANCESTORS: usize = 3;

/// A program name the way a person says it: `ssh-keygen.exe` is `ssh-keygen`.
pub(crate) fn program_name(name: &str) -> &str {
    let stem = name.len().checked_sub(4).and_then(|cut| name.split_at_checked(cut));
    match stem {
        Some((stem, extension)) if !stem.is_empty() && extension.eq_ignore_ascii_case(".exe") => {
            stem
        }
        _ => name,
    }
}

pub(super) fn process_fact(process: &Process, origin: &Origin) -> Fact {
    let requester = program_name(&process.name);
    let mut value = tr!("{requester} (pid {pid})", requester = requester, pid = process.pid);
    // A shell that starts itself again adds nothing to the picture.
    let mut chain: Vec<&str> = process.ancestors.iter().map(|name| program_name(name)).collect();
    chain.dedup();
    if chain.first() == Some(&requester) {
        chain.remove(0);
    }
    for ancestor in chain.iter().take(SHOWN_ANCESTORS) {
        value.push_str(" \u{2190} ");
        value.push_str(ancestor);
    }
    if chain.len() > SHOWN_ANCESTORS {
        value.push_str(" \u{2190} \u{2026}");
    }
    // For a forwarded request the process on this machine is only the ssh client that
    // carries it; the program that asked runs on the other host.
    let label = if matches!(origin, Origin::Forwarded { .. }) {
        tr!("Carried by")
    } else {
        tr!("Asked by")
    };
    Fact { label, value, caution: false }
}

/// The label of the folder line. It says where the process works, as the process reports it,
/// and not "repository" or "project": nothing here checks that the folder is either.
fn folder_label() -> &'static str {
    tr!("Working in")
}

/// The most columns of the folder line, where a narrow character takes one and a wide one
/// (CJK, fullwidth, emoji) two. A typical path under `~` fits one line of the dialog's
/// list; a longer one wraps to a second, and this bound keeps it from a third.
const MAX_FOLDER_COLUMNS: usize = 56;

/// The most characters kept of the distribution's name, with the parentheses around it
/// taking [`MAX_FOLDER_DISTRIBUTION_CHARS`] + 3 of the line. That leaves a path at least
/// 38 characters.
const MAX_FOLDER_DISTRIBUTION_CHARS: usize = 15;

/// The line that says where the requesting process works: `chaveiro · ~\projects\chaveiro`,
/// and for a request from WSL `chaveiro · /home/ana/projects/chaveiro (Ubuntu)`.
///
/// The process chooses this directory, so the line is a hint that the signature is for the
/// folder the user thinks it is for. It is never marked as a caution and never changes the
/// buttons, and it is left out for a forwarded request, where the local process only
/// carries a request that another host made. `home` is the user's home folder on this
/// computer: it makes a path under it start with `~`. A WSL path is not shortened that way,
/// since the home folder inside the distribution is not known here.
pub(super) fn folder_fact(process: &Process, origin: &Origin, home: Option<&str>) -> Option<Fact> {
    let distribution = match origin {
        Origin::Local => None,
        Origin::Wsl { distribution } => Some(distribution.as_deref()),
        // The directory is read through the host's `/proc`, which does not show a path as the
        // container sees it.
        Origin::Container { .. } | Origin::Forwarded { .. } | Origin::Unknown => return None,
    };
    // The agent cleans these too; the dialog does not rely on it.
    let directory = without_disguises(process.working_directory.as_deref()?);
    if directory.is_empty() {
        return None;
    }
    let separator = if is_windows_path(&directory) { '\\' } else { '/' };
    let shown = match (distribution, home) {
        (None, Some(home)) => under_home(&directory, home, separator),
        _ => directory,
    };
    let suffix = distribution
        .flatten()
        .map(without_disguises)
        .filter(|name| !name.is_empty())
        .map_or_else(String::new, |name| {
            format!(" ({})", elide_middle(&name, MAX_FOLDER_DISTRIBUTION_CHARS))
        });
    Some(Fact {
        label: folder_label(),
        value: folder_line(&shown, separator, &suffix),
        caution: false,
    })
}

/// The most columns of the certificate line. It wraps to a second line of the list at most,
/// like the folder line, with the end of the certificate's life always on it.
const MAX_CERTIFICATE_COLUMNS: usize = 56;

fn certificate_label() -> &'static str {
    tr!("Certificate")
}

/// Says who set up a certificate that is not the one chaveiro serves for the key.
pub(super) fn certificate_source_label() -> &'static str {
    tr!("Set up by")
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// The line about the certificate a login presents: `alice@example.com · alice, deploy ·
/// until 18:40`, with the day before the time when it is not the day of `now`.
///
/// The key id and the principals are whatever the authority wrote, so they go through the
/// same filter as a folder name, and are cut to fit [`MAX_CERTIFICATE_COLUMNS`] before the
/// end of the validity, which is never cut: it is the part that says when this stops working.
pub(super) fn certificate_fact(
    certificate: &LoginCertificate,
    now: u64,
    offsets: &dyn UtcOffsets,
) -> Fact {
    let key_id = without_disguises(&certificate.key_id);
    let principals: Vec<String> = certificate
        .principals
        .iter()
        .map(|principal| without_disguises(principal))
        .filter(|principal| !principal.is_empty())
        .collect();
    let principals =
        if principals.is_empty() { tr!("any user").to_owned() } else { principals.join(", ") };
    let until = match certificate.valid_before {
        Some(end) => tr!("until {moment}", moment = clock_words(end, now, offsets)),
        None => tr!("no expiry").to_owned(),
    };
    Fact {
        label: certificate_label(),
        value: certificate_line(&key_id, &principals, &until),
        // A certificate the client brought is whatever the client says it is.
        caution: certificate.client_presented,
    }
}

/// `18:40` for a moment on the day of `now`, `2026-12-12 18:40` for another day, in the
/// user's local time. Without an offset from the system the time is UTC, and says so.
fn clock_words(moment: u64, now: u64, offsets: &dyn UtcOffsets) -> String {
    let offset = offsets.utc_offset_at(moment);
    let day_and_time = |at: u64| {
        let words = local_time_words(at, offset.unwrap_or(0));
        // `2026-12-07 14:09:14 UTC-03:00`: the day, then the time to the minute.
        (
            words.get(..10).unwrap_or_default().to_owned(),
            words.get(11..16).unwrap_or_default().to_owned(),
        )
    };
    let (day, time) = day_and_time(moment);
    let (today, _) = day_and_time(now);
    let zone = if offset.is_none() { " UTC" } else { "" };
    if day == today { format!("{time}{zone}") } else { format!("{day} {time}{zone}") }
}

/// `key_id · principals · until`, the first two cut so the whole fits the line: each keeps
/// half of the room, and one that needs less gives the rest to the other.
fn certificate_line(key_id: &str, principals: &str, until: &str) -> String {
    const SEPARATOR: &str = " \u{b7} ";
    let separator = width_of(SEPARATOR);
    let room = MAX_CERTIFICATE_COLUMNS.saturating_sub(width_of(until) + separator);
    if key_id.is_empty() {
        return format!("{}{SEPARATOR}{until}", elide_end(principals, room));
    }
    let shared = room.saturating_sub(separator);
    let half = shared / 2;
    let (key_id_width, principals_width) = (width_of(key_id), width_of(principals));
    let (key_id_room, principals_room) = if key_id_width <= half {
        (key_id_width, shared - key_id_width)
    } else if principals_width <= half {
        (shared - principals_width, principals_width)
    } else {
        (shared - half, half)
    };
    format!(
        "{}{SEPARATOR}{}{SEPARATOR}{until}",
        elide_end(key_id, key_id_room),
        elide_end(principals, principals_room)
    )
}

/// `text` cut to `max` columns with an ellipsis in place of its end. A wide character that
/// does not fit is left out, so the result is never wider than `max`, except for the
/// ellipsis alone when `max` is 0.
pub(crate) fn elide_end(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_owned();
    }
    let room = max.saturating_sub(1);
    let mut kept = String::new();
    let mut used = 0;
    for character in text.chars() {
        if used + columns(character) > room {
            break;
        }
        kept.push(character);
        used += columns(character);
    }
    format!("{kept}\u{2026}")
}

/// How many columns `character` takes on a line: two for a wide one, one otherwise. An
/// approximation without a width table: the blocks of East Asian wide and fullwidth
/// characters, Hangul syllables, and the emoji blocks. A narrow font and a wide character
/// are both within a column of the truth, which is enough to bound the lines a text wraps to.
fn columns(character: char) -> usize {
    let wide = matches!(
        character,
        '\u{1100}'..='\u{115F}'
            | '\u{2E80}'..='\u{303E}'
            | '\u{3041}'..='\u{33FF}'
            | '\u{3400}'..='\u{4DBF}'
            | '\u{4E00}'..='\u{9FFF}'
            | '\u{A000}'..='\u{A4CF}'
            | '\u{AC00}'..='\u{D7A3}'
            | '\u{F900}'..='\u{FAFF}'
            | '\u{FE30}'..='\u{FE6F}'
            | '\u{FF00}'..='\u{FF60}'
            | '\u{FFE0}'..='\u{FFE6}'
            | '\u{1F300}'..='\u{1F64F}'
            | '\u{1F680}'..='\u{1F6FF}'
            | '\u{1F900}'..='\u{1F9FF}'
            | '\u{20000}'..='\u{3FFFD}'
    );
    if wide { 2 } else { 1 }
}

/// The columns `text` takes, as [`columns`] counts them.
pub(crate) fn width_of(text: &str) -> usize {
    text.chars().map(columns).sum()
}

/// Whether `path` is spelled as a Windows path: a drive letter, or a UNC or device prefix.
/// The spelling, not the host the dialog runs on, decides how the path is split.
fn is_windows_path(path: &str) -> bool {
    let mut chars = path.chars();
    let drive = matches!((chars.next(), chars.next()), (Some(letter), Some(':')) if letter.is_ascii_alphabetic());
    drive || path.starts_with(r"\\")
}

/// `path` with `home` at its start replaced by `~`, when the path is the home folder or
/// inside it. Windows paths compare without regard to case, as the file system does.
fn under_home(path: &str, home: &str, separator: char) -> String {
    let home = home.trim_end_matches(['/', '\\']);
    let prefix: String = path.chars().take(home.chars().count()).collect();
    let same = if separator == '\\' { prefix.eq_ignore_ascii_case(home) } else { prefix == home };
    let rest = path.get(prefix.len()..).unwrap_or_default();
    // The next character must end the home folder's name: `/home/ana` is not the home of
    // `/home/anabel`.
    if home.is_empty() || !same || !(rest.is_empty() || rest.starts_with(['/', '\\'])) {
        return path.to_owned();
    }
    format!("~{rest}")
}

/// The folder line for `path`: its last component, a dot, then the path, as long as that
/// and `suffix` fit [`MAX_FOLDER_COLUMNS`]. Past that the name is not repeated: it ends the
/// path, and a path cut in its middle keeps more of its end than of its start, so the
/// folder stays readable and the room goes to the path. A root, or a path that is only `~`,
/// has no name to put first.
fn folder_line(path: &str, separator: char, suffix: &str) -> String {
    // A Windows path may use either slash.
    let is_separator = |c: char| c == separator || (separator == '\\' && c == '/');
    let trimmed = path.trim_end_matches(is_separator);
    // A root (`/`, `C:\`) keeps the separator that makes it one.
    let path = if trimmed.is_empty() || trimmed.ends_with(':') { path } else { trimmed };
    let name = path.trim_end_matches(is_separator).rsplit(is_separator).next().unwrap_or_default();
    let has_name = !name.is_empty() && !name.ends_with(':') && name != path;
    if has_name {
        let whole = format!("{name} \u{b7} {path}{suffix}");
        if width_of(&whole) <= MAX_FOLDER_COLUMNS {
            return whole;
        }
    }
    let room = MAX_FOLDER_COLUMNS.saturating_sub(width_of(suffix));
    format!("{}{suffix}", elide_keeping_end(path, room))
}

/// `text` cut to `max` columns with an ellipsis in place of the middle, keeping twice as
/// much of the end as of the start: the last folders of a path say more than the first. A
/// wide character that does not fit the room is left out, so the result is never wider
/// than `max`, except for the ellipsis alone when `max` is 0.
pub(crate) fn elide_keeping_end(text: &str, max: usize) -> String {
    if width_of(text) <= max {
        return text.to_owned();
    }
    let kept = max.saturating_sub(1);
    let head_room = kept / 3;
    let mut head = String::new();
    let mut head_width = 0;
    for character in text.chars() {
        if head_width + columns(character) > head_room {
            break;
        }
        head.push(character);
        head_width += columns(character);
    }
    let tail_room = kept - head_width;
    let mut tail = Vec::new();
    let mut tail_width = 0;
    for character in text.chars().rev() {
        if tail_width + columns(character) > tail_room {
            break;
        }
        tail.push(character);
        tail_width += columns(character);
    }
    let end: String = tail.into_iter().rev().collect();
    format!("{head}\u{2026}{end}")
}

#[cfg(test)]
mod tests;
