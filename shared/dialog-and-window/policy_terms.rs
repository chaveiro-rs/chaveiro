// SPDX-License-Identifier: GPL-3.0-or-later

//! The values of a key's policy that the configuration names, in words, for the approval
//! dialog and the window.
//!
//! Each of them includes this file by path: the text goes through the catalog of the
//! program that compiles it, so it cannot live in a library crate.

use chaveiro_i18n::tr;

/// A session event that locks the vault or the key, in words. An event this version does
/// not know is shown as it came, with its dashes taken out.
pub(crate) fn relock_event_words(event: &str) -> String {
    match event {
        "screen-lock" => tr!("screen lock").into(),
        "suspend" => tr!("suspend").into(),
        "logout" => tr!("logout").into(),
        other => other.replace('-', " "),
    }
}

/// The events of `list`, as the configuration writes them (`[screen-lock, suspend]`), in
/// words.
pub(crate) fn relock_list_words(list: &str) -> String {
    let words: Vec<String> = items_of(list).map(relock_event_words).collect();
    if words.is_empty() { tr!("nothing").to_owned() } else { words.join(", ") }
}

/// The rules of `list`, as the configuration writes them (`[local, wsl]`), in words.
pub(crate) fn origin_list_words(list: &str) -> String {
    items_of(list).map(origin_rule_words).collect::<Vec<_>>().join(", ")
}

fn items_of(list: &str) -> impl Iterator<Item = &str> {
    let items = list.trim_start_matches('[').trim_end_matches(']').split(", ");
    items.filter(|item| !item.is_empty())
}

/// Where the user may be asked, in words.
pub(crate) fn prompt_mode_words(mode: &str) -> String {
    match mode {
        "gui-only" => tr!("dialog only").to_owned(),
        "any" => tr!("dialog or terminal").to_owned(),
        other => other.to_owned(),
    }
}

/// Whether the dialog offers a burst of uses, in words.
pub(crate) fn burst_words(offered: &str) -> String {
    match offered {
        "true" => tr!("burst" => "offered").to_owned(),
        "false" => tr!("burst" => "not offered").to_owned(),
        other => other.to_owned(),
    }
}

/// Where a policy lets requests come from, in words. A rule this version does not know is
/// shown as it came.
pub(crate) fn origin_rule_words(rule: &str) -> String {
    match rule {
        "local" => tr!("this computer").to_owned(),
        "wsl" => "WSL".to_owned(),
        "container" => tr!("containers").to_owned(),
        "unknown" => tr!("clients that do not say").to_owned(),
        other => other
            .strip_prefix("forwarded:")
            .map_or_else(|| other.to_owned(), |host| tr!("forwarded from {host}", host = host)),
    }
}
