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
