// SPDX-License-Identifier: GPL-3.0-or-later

//! `status` and `reload`: the agent, its vaults, its hardening and its problems.

use std::fmt::Write as _;

use chaveiro_core::display_text::{lines_without_disguises, without_disguises};
use chaveiro_core::version_skew::Release;
use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{
    DaemonStatus, MachineNote, Problem, SignSessionStatus, VaultRow, VaultStatus, WslCompatibility,
    WslListener,
};

use super::setup::allow_wsl_words;
use super::ssh_keys::add_a_key_words;
use super::vault_access::vault_state_word;
use super::{NoKeys, Style, Tone, no_keys_served, table, write_rows};
use crate::duration::human_duration;
use crate::explanation::worded;
use crate::offers::VaultOffers;

/// The `machine` section of `chaveiro status`: one row per setting a protection depends on,
/// its state painted as a warning when it leaves that protection without it. Empty for no
/// notes, which is what an older agent sends.
fn machine_section(style: Style, notes: &[MachineNote]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let rows: Vec<Vec<(String, Option<Tone>)>> = notes
        .iter()
        .map(|note| {
            let state = match note.state.as_str() {
                "on" => tr!("machine setting state" => "on"),
                "off" => tr!("machine setting state" => "off"),
                _ => tr!("machine setting state" => "unknown"),
            };
            let tone = if note.exposes { Tone::Warning } else { Tone::Dim };
            vec![
                (format!("  {}", note.setting), Some(Tone::Strong)),
                (state.to_owned(), Some(tone)),
                (worded(note.explanation.as_ref(), &note.detail), None),
            ]
        })
        .collect();
    format!(
        "
{}  {}
{}",
        style.paint(Tone::Strong, tr!("machine")),
        style.paint(Tone::Dim, tr!("(notes: the agent runs the same either way)")),
        table(style, &rows)
    )
}

fn problems_section(style: Style, problems: &[Problem]) -> String {
    if problems.is_empty() {
        return String::new();
    }
    let mut out = format!("\n{}\n", style.paint(Tone::Warning, tr!("problems")));
    for problem in problems {
        let message = worded(problem.explanation.as_ref(), &problem.message);
        let message = lines_without_disguises(&message);
        let subject = without_disguises(&problem.subject);
        let _ = writeln!(out, "  {}  {message}", style.paint(Tone::Strong, &subject));
    }
    out
}

/// `chaveiro status`.
#[must_use]
pub fn status(style: Style, status: &DaemonStatus) -> String {
    let mut out = tr!(
        "{agent} {version} · pid {pid} · up {uptime}\n",
        agent = style.paint(Tone::Strong, "chaveiro-agent"),
        version = status.version,
        pid = status.pid,
        uptime = human_duration(status.uptime_seconds),
    );
    let keys = match (status.keys, status.unlocked_keys) {
        (0, _) => tr!("none served").to_owned(),
        (served, 0) => tr!("{served} served, all locked", served = served),
        (served, unlocked) => {
            tr!("{served} served, {unlocked} unlocked", served = served, unlocked = unlocked)
        }
    };
    let prompter = if status.prompter_available {
        status.prompter.clone()
    } else {
        format!(
            "{}  {}",
            status.prompter,
            style.paint(
                Tone::Warning,
                tr!("(no dialog can open: signatures that need an approval are refused; \
                     `chaveiro ssh unlock <key>` (a key file) or `chaveiro vault unlock` (a \
                     key of the vault) asks in this terminal, and a key with gate = \"none\" \
                     then signs unattended)")
            )
        )
    };
    let mut rows = Vec::new();
    // First, where it is seen: an update waits for the user to restart the agent, which is
    // news to a person who ran `apt upgrade` and expects the new version to be running.
    if status.update_installed {
        rows.push((
            tr!("row label" => "update"),
            style.paint(Tone::Warning, update_installed_words()),
        ));
    } else if let Some(version) = &status.update_available {
        // A release the daily check found; nothing is wrong, so it is not a warning.
        rows.push((
            tr!("row label" => "update"),
            tr!(
                "{version} is available: `chaveiro update check` says how to install it",
                version = version
            ),
        ));
    }
    rows.push((tr!("row label" => "keys"), keys));
    if status.vaults.is_empty() {
        // An agent older than the rows says only what its one vault is.
        if let Some(vault) = &status.vault {
            rows.push((tr!("row label" => "vault"), vault_state_and_source(style, vault)));
        }
    } else {
        for row in &status.vaults {
            rows.push((tr!("row label" => "vault"), vault_row_words(style, row)));
        }
    }
    // Where the vault's tokens, API key and quick unlock key are kept: the one thing a
    // person who stores secrets in a keyring asks of the status.
    if let Some(store) = &status.credential_store {
        rows.push((tr!("row label" => "secrets"), store.clone()));
    }
    rows.push((tr!("row label" => "agent"), status.agent_endpoint.clone()));
    if let Some(wsl) = &status.wsl_endpoint {
        rows.push((tr!("row label" => "wsl"), wsl.clone()));
    }
    // A listener whose version is not the agent's: the one thing a person who updated one
    // side and not the other needs to see, before a refusal in a log tells them.
    for listener in &status.wsl_listeners {
        if let Some(words) = wsl_listener_words(&status.version, listener) {
            rows.push((tr!("row label" => "listener"), style.paint(Tone::Warning, &words)));
        }
    }
    rows.push((tr!("row label" => "config"), status.config_file.clone()));
    // Whether the file in force is what the user approved: only a daemon with a baseline
    // says.
    if let Some(configuration) = &status.configuration {
        let tone = if configuration.verified { Tone::Good } else { Tone::Warning };
        rows.push((
            tr!("row label" => "baseline"),
            style.paint(tone, &worded(configuration.explanation.as_ref(), &configuration.detail)),
        ));
    }
    rows.push((tr!("row label" => "prompter"), prompter));
    rows.push((tr!("row label" => "hardened"), hardening(style, &status.hardening)));
    if let Some(backend) = &status.sealing {
        rows.push((tr!("row label" => "sealed"), sealing_words(style, backend)));
    }
    if let Some(readable) = status.helpers_readable {
        rows.push((tr!("row label" => "helpers"), helpers_readable_words(style, readable)));
    }
    write_rows(&mut out, style, &rows);
    out.push_str(&next_step_section(status));
    out.push_str(&sessions_section(style, &status.sign_sessions));
    out.push_str(&machine_section(style, &status.machine));
    out.push_str(&problems_section(style, &status.problems));
    out
}

/// What `chaveiro status` says to do when no key is served. Keys that failed to load are
/// left to the problems section, which says why.
fn next_step_section(status: &DaemonStatus) -> String {
    if status.keys > 0 {
        return String::new();
    }
    match NoKeys::of(status) {
        NoKeys::Failed(_) => String::new(),
        // The `config` row above already says where the file is.
        NoKeys::NothingConfigured => format!("\n{}\n", add_a_key_words()),
        why => format!("\n{}", no_keys_served(&why)),
    }
}

/// The signing sessions in force: what signs without asking, for what, and how long still.
/// Nothing when there is none.
fn sessions_section(style: Style, sessions: &[SignSessionStatus]) -> String {
    if sessions.is_empty() {
        return String::new();
    }
    let mut out = format!(
        "\n{}\n",
        style.paint(Tone::Warning, tr!("signing without asking (`chaveiro ssh lock` ends it):"))
    );
    for session in sessions {
        out.push_str(&tr!(
            "  {key}: \"{namespace}\" files for {program} (pid {pid}, {origin}), {time} left\n",
            key = without_disguises(&session.key),
            namespace = without_disguises(&session.namespace),
            program = without_disguises(&session.program),
            pid = session.pid,
            origin = without_disguises(&session.origin),
            time = human_duration(session.remaining_seconds),
        ));
    }
    out
}

/// What the `listener` row says of a WSL listener whose version is not the agent's, or
/// `None` for one that matches, or whose state this build does not know.
fn wsl_listener_words(agent_version: &str, listener: &WslListener) -> Option<String> {
    // The dialog names it the same way: `WSL · Ubuntu`.
    let place = listener
        .distribution
        .as_deref()
        .map_or_else(|| "WSL".to_owned(), |name| format!("WSL \u{b7} {name}"));
    let place = without_disguises(&place);
    let version = &without_disguises(listener.version.as_deref().unwrap_or_default());
    match listener.compatibility {
        WslCompatibility::Compatible => Some(tr!(
            "{place} runs chaveiro-wsl {version}, the agent is {agent}: within one release, so it still works; update the older one",
            place = place,
            version = version,
            agent = agent_version,
        )),
        WslCompatibility::Refused => {
            // Which one to update: the listener when it is the older of the two.
            let listener_is_older = Release::parse(version)
                .zip(Release::parse(agent_version))
                .is_some_and(|(listener, agent)| listener.is_older_than(agent));
            let update = if listener_is_older {
                tr!("run `chaveiro wsl install` to update it")
            } else {
                tr!("update chaveiro-agent on Windows")
            };
            Some(tr!(
                "{place} runs chaveiro-wsl {version}, the agent is {agent}: more than one release apart, so its connections are refused; {update}",
                place = place,
                version = version,
                agent = agent_version,
                update = update,
            ))
        }
        // A version that is there but is not major.minor.patch: said apart from none at all.
        WslCompatibility::Unknown if listener.version.is_some() => Some(tr!(
            "{place} runs a chaveiro-wsl that reports the version {version}, which cannot be read, the agent is {agent}: it works, but check which program it is; update it",
            place = place,
            version = version,
            agent = agent_version,
        )),
        WslCompatibility::Unknown => Some(tr!(
            "{place} runs a chaveiro-wsl that reports no version, the agent is {agent}: it works, but is from before the version check; update it",
            place = place,
            agent = agent_version,
        )),
        // The same version, and a state of a newer agent, say nothing.
        _ => None,
    }
}

/// `unlocked · ana@example.com at https://vault.example.com`: the state of `vault` and
/// where it comes from.
fn vault_state_and_source(style: Style, vault: &VaultStatus) -> String {
    let (state, tone) = vault_state_word(vault);
    let whose = match (VaultOffers::of(vault).kind_name(), &vault.account) {
        // A file is named by its path: its account is only the file's name.
        (Some(kind), _) => format!("{kind} {}", vault.server),
        (None, Some(account)) => {
            tr!("{account} at {server}", account = account, server = vault.server)
        }
        (None, None) => vault.server.clone(),
    };
    format!("{} · {}", style.paint(tone, state), without_disguises(&whose))
}

/// One vault's row of `chaveiro status`: its name, state and source, then how it locks
/// and whether quick unlock is on.
fn vault_row_words(style: Style, row: &VaultRow) -> String {
    let timer = if row.lock_after == "never" {
        tr!("no lock timer").to_owned()
    } else {
        tr!("locks after {time} unused", time = row.lock_after)
    };
    let events = if row.relock_on.is_empty() {
        tr!("no lock events").to_owned()
    } else {
        tr!("locks on {events}", events = row.relock_on.join(", "))
    };
    let mut words = format!(
        "{} · {} · {timer} · {events}",
        style.paint(Tone::Strong, &without_disguises(&row.name)),
        vault_state_and_source(style, &row.status)
    );
    match row.quick_unlock {
        Some(true) => {
            words.push_str(" · ");
            words.push_str(tr!("quick unlock on"));
        }
        Some(false) => {
            words.push_str(" · ");
            words.push_str(tr!("quick unlock off"));
        }
        None => {}
    }
    words
}

/// What the `update` row of `chaveiro status` says when the agent's program was replaced
/// while it ran.
fn update_installed_words() -> &'static str {
    tr!("installed; restart needed: `chaveiro stop`, then start `chaveiro-agent` again")
}

/// `chaveiro gui`. `already` when the window was open and was asked to come forward.
#[must_use]
pub fn window_opened(already: bool) -> String {
    if already {
        tr!("The window is open already; the agent brought it forward.\n").to_owned()
    } else {
        tr!("The agent opened its window.\n").to_owned()
    }
}

/// How much of the daemon's self-protection is in effect. The names are in `--json`.
fn hardening(style: Style, measures: &[String]) -> String {
    match measures.len() {
        0 => style
            .paint(Tone::Warning, tr!("no (other programs of yours can read the agent's memory)")),
        count => trn!(
            "{count} measure in effect",
            "{count} measures in effect",
            count as u64,
            count = count
        ),
    }
}

/// What keeps the key that seals the unlocked secrets: a backend of the system, or the
/// agent's own memory, where a dump of the agent finds it beside them.
fn sealing_words(style: Style, backend: &str) -> String {
    if backend == chaveiro_proto::SEALING_IN_PROCESS {
        style.paint(
            Tone::Warning,
            tr!("no, only pinned (the key that seals unlocked secrets is in the agent's memory)"),
        )
    } else {
        style.paint(Tone::Good, &tr!("yes, under {backend}", backend = backend))
    }
}

/// Whether the dialog and window programs can be read by the user's programs, which on Linux
/// decides whether they can be attached to before they harden themselves. The default
/// install is readable, so that is information, not a warning.
fn helpers_readable_words(style: Style, readable: bool) -> String {
    if readable {
        tr!("readable by your programs (open to attach to until they harden themselves)").to_owned()
    } else {
        style.paint(Tone::Good, tr!("not readable by your programs (started non-dumpable)"))
    }
}

/// `chaveiro reload`.
#[must_use]
pub fn reloaded(style: Style, keys: u32, problems: &[Problem]) -> String {
    let problems = problems_section(style, problems);
    match keys {
        0 => tr!("Configuration reloaded: no keys served.\n{problems}", problems = problems),
        keys => trn!(
            "Configuration reloaded: {count} key served.\n{problems}",
            "Configuration reloaded: {count} keys served.\n{problems}",
            u64::from(keys),
            count = keys,
            problems = problems
        ),
    }
}

/// What `chaveiro status` adds after `keys` refused requests from WSL.
#[must_use]
pub fn wsl_refusals_section(keys: &[String]) -> String {
    if keys.is_empty() {
        return String::new();
    }
    format!(
        "\n{}\n{}\n",
        tr!(
            "Requests from WSL were refused in the last day by keys that do not allow it: {keys}.",
            keys = without_disguises(&keys.join(", "))
        ),
        allow_wsl_words()
    )
}

#[cfg(test)]
mod tests;
