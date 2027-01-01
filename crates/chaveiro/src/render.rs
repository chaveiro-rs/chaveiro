// SPDX-License-Identifier: GPL-3.0-or-later

//! Turning the daemon's answers into text for a terminal.
//!
//! Everything here is a pure function from data to a `String`, so the layout is tested
//! without a daemon or a terminal.
//!
//! Names of items, folders, vaults, programs and the like were chosen by whoever can write
//! them, and so were a server's words: each goes through [`without_disguises`] on its way
//! into a sentence or a table, so that none can move the cursor, add a line or reorder the
//! text. `--json` carries them as they are.

use std::fmt::Write as _;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::explanation::worded;
use crate::offers::VaultOffers;
use crate::ssh_setup::{OpenSsh, shell_word};
use chaveiro_core::display_text::{lines_without_disguises, without_disguises};
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::version_skew::Release;
use chaveiro_i18n::{tr, trn};
use chaveiro_platform::autostart::AutostartState;
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_platform::paths::{Endpoint, System};
use chaveiro_proto::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditOutcome, AuditRecord, BrowserProfile,
    DaemonStatus, KeepassCreated, KeepassKeyChanged, KeepassSettings, KeepassSettingsChanged,
    MachineNote, Problem, ProblemKind, SHORT_ITEM_ID_LENGTH, SignSessionStatus, SshEnclaveAccess,
    SshKey, SshKeyCertificate, SshKeyCertificateState, SshKeyState, TransferCounts, TransferLoss,
    VaultExportReport, VaultFolder, VaultFolderWritten, VaultHistory, VaultHistoryWritten,
    VaultImportReport, VaultItem, VaultItemType, VaultLoginMethod, VaultMoved, VaultQuickUnlock,
    VaultRow, VaultSourceApproved, VaultSshKeyCreated, VaultState, VaultStatus, VaultTrashEmptied,
    VaultWritten, WslCompatibility, WslListener, local_time_words, parse_rfc3339_utc,
    utc_time_words,
};

pub use crate::duration::human_duration;
use crate::history_field::history_field_words;

/// How to decorate the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Style {
    /// Whether to use ANSI colors.
    pub color: bool,
}

/// The colors in use. Meaning first: green is fine, yellow wants attention, red was
/// stopped, dim is secondary.
#[derive(Debug, Clone, Copy)]
enum Tone {
    Good,
    Warning,
    Bad,
    Dim,
    Strong,
}

impl Style {
    /// Plain text.
    pub const PLAIN: Self = Self { color: false };

    fn paint(self, tone: Tone, text: &str) -> String {
        if !self.color {
            return text.to_owned();
        }
        let code = match tone {
            Tone::Good => "32",
            Tone::Warning => "33",
            Tone::Bad => "31",
            Tone::Dim => "2",
            Tone::Strong => "1",
        };
        format!("\u{1b}[{code}m{text}\u{1b}[0m")
    }
}

/// Writes `rows` as indented `label  value` lines. The labels are padded to the widest,
/// and to 8 at least, which is as wide as the English ones: a translation with a longer
/// label widens the column and does not run into its value.
fn write_rows(out: &mut String, style: Style, rows: &[(&str, String)]) {
    let width = rows.iter().map(|(label, _)| label.chars().count()).max().unwrap_or(0).max(8);
    for (label, value) in rows {
        let _ = writeln!(out, "  {}  {value}", style.paint(Tone::Dim, &format!("{label:<width$}")));
    }
}

/// The start of an item's id, which names it on the command line too.
fn short_item_id(id: &str) -> String {
    without_disguises(id).chars().take(SHORT_ITEM_ID_LENGTH).collect()
}

/// The first row of a [`table`]: its column titles, dimmed.
fn header_row(titles: &[&str]) -> Vec<(String, Option<Tone>)> {
    titles.iter().map(|title| ((*title).to_owned(), Some(Tone::Dim))).collect()
}

/// Lays `rows` out in columns, each as wide as its widest cell, two spaces apart. A cell
/// is its text and the tone to paint it with; the padding is computed on the plain text,
/// so colors do not shift the columns. Cells hold names, so each is cleaned here.
fn table(style: Style, rows: &[Vec<(String, Option<Tone>)>]) -> String {
    let rows: Vec<Vec<(String, Option<Tone>)>> = rows
        .iter()
        .map(|row| row.iter().map(|(text, tone)| (without_disguises(text), *tone)).collect())
        .collect();
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    let widths: Vec<usize> = (0..columns)
        .map(|column| {
            rows.iter()
                .filter_map(|row| row.get(column))
                .map(|(text, _)| text.chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let mut out = String::new();
    for row in rows {
        let last = row.len().saturating_sub(1);
        for (column, (text, tone)) in row.iter().enumerate() {
            let painted = tone.map_or_else(|| text.clone(), |tone| style.paint(tone, text));
            out.push_str(&painted);
            if column < last {
                let width = widths.get(column).copied().unwrap_or(0);
                let padding = width.saturating_sub(text.chars().count()) + 2;
                out.push_str(&" ".repeat(padding));
            }
        }
        out.push('\n');
    }
    out
}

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

fn vault_state_word(vault: &VaultStatus) -> (&'static str, Tone) {
    match vault.state {
        // Nobody can log in to a file that is missing: it is not "logged out".
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            (tr!("vault state" => "unavailable"), Tone::Warning)
        }
        VaultState::LoggedOut => (tr!("vault state" => "logged out"), Tone::Warning),
        VaultState::Locked => (tr!("vault state" => "locked"), Tone::Dim),
        VaultState::Unlocked => (tr!("vault state" => "unlocked"), Tone::Good),
    }
}

/// `3 SSH keys`, for a sentence about the vault.
fn ssh_keys_of_the_vault(count: u32) -> String {
    match count {
        0 => tr!("no SSH keys").to_owned(),
        count => trn!("{count} SSH key", "{count} SSH keys", u64::from(count), count = count),
    }
}

/// `3 SSH keys served`, for the line of `vault status`.
fn ssh_keys_served(count: u32) -> String {
    match count {
        0 => tr!("no SSH keys served").to_owned(),
        count => {
            trn!(
                "{count} SSH key served",
                "{count} SSH keys served",
                u64::from(count),
                count = count
            )
        }
    }
}

/// `chaveiro vault`.
#[must_use]
pub fn vault_status(style: Style, vault: &VaultStatus) -> String {
    let (state, tone) = vault_state_word(vault);
    let offers = VaultOffers::of(vault);
    let mut rows = vec![(tr!("row label" => "state"), style.paint(tone, state))];
    if let Some(source) = offers.source_words() {
        rows.push((tr!("row label" => "source"), source));
    }
    // Only a source with an account has one to show, a login to describe and a sync to
    // report on; a file's account is its name, which the heading carries.
    if offers.login()
        && let Some(account) = &vault.account
    {
        rows.push((tr!("row label" => "account"), without_disguises(account)));
    }
    if offers.login()
        && let Some(method) = vault.login_method
    {
        rows.push((tr!("row label" => "login"), login_method_words(method).to_owned()));
    }
    if let Some(reason) = &vault.reason {
        rows.push((tr!("row label" => "why"), without_disguises(reason)));
    }
    let sync_problem = vault.sync_problem.as_deref().map(without_disguises);
    rows.push((tr!("row label" => "ssh keys"), ssh_keys_served(vault.ssh_keys)));
    if offers.sync() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push((
                tr!("row label" => "synced"),
                tr!("{age} ago", age = human_duration(seconds)),
            ));
        }
        if vault.login_required {
            // The server asked for nothing when the agent could not read its tokens from
            // the keyring: the words must not blame it.
            let words = if vault.keyring_problem.is_some() {
                tr!("the keyring was not in use when the agent started, so its stored login was \
                     not read; unlock the keyring and restart the agent, or log in again")
            } else {
                tr!("the server wants a new login before it syncs again")
            };
            rows.push((tr!("row label" => "sync"), style.paint(Tone::Warning, words)));
        } else if let Some(problem) = &sync_problem {
            // The copy on the device stays usable, so this is a warning and not an error.
            rows.push((
                tr!("row label" => "sync"),
                style.paint(Tone::Warning, &tr!("failed: {problem}", problem = problem)),
            ));
        }
    }
    // A file is read, not synced, and by the agent itself when it changes.
    if !offers.sync() && !offers.login() {
        if let Some(seconds) = vault.synced_seconds_ago {
            rows.push((
                tr!("row label" => "read"),
                tr!("{age} ago", age = human_duration(seconds)),
            ));
        }
        if let Some(problem) = &sync_problem {
            // What was read before stays usable, so this is a warning and not an error.
            rows.push((
                tr!("row label" => "reload"),
                style.paint(Tone::Warning, &tr!("failed: {problem}", problem = problem)),
            ));
        }
    }
    for warning in &vault.warnings {
        // The warning is the agent's own sentence, in English.
        rows.push((
            tr!("row label" => "warning"),
            style.paint(Tone::Warning, &without_disguises(&warning.to_string())),
        ));
    }
    let server = without_disguises(&vault.server);
    let mut out = format!("{} {server}\n", style.paint(Tone::Strong, tr!("vault")));
    write_rows(&mut out, style, &rows);
    out
}

/// The account of `vault`, or its server or file when it has none to name.
fn account_name(vault: &VaultStatus) -> String {
    without_disguises(vault.account.as_deref().unwrap_or(&vault.server))
}

/// `chaveiro vault unlock`. `now` says whether this command unlocked it.
#[must_use]
pub fn vault_unlocked(vault: &VaultStatus, now: bool) -> String {
    if !now {
        return tr!("The vault is already unlocked.\n").to_owned();
    }
    let account = account_name(vault);
    tr!(
        "Vault unlocked: {account}, {keys} at hand.\n",
        account = account,
        keys = ssh_keys_of_the_vault(vault.ssh_keys)
    )
}

/// `chaveiro vault login`. `now` says whether this command logged in.
#[must_use]
pub fn vault_logged_in(vault: &VaultStatus, now: bool, chosen: Option<&str>) -> String {
    let account = account_name(vault);
    match (now, vault.state) {
        (true, _) => tr!(
            "Logged in as {account}: the vault is unlocked, {keys} at hand.\n",
            account = account,
            keys = ssh_keys_of_the_vault(vault.ssh_keys)
        ),
        (false, VaultState::Unlocked) => {
            tr!("Already logged in as {account}.\n", account = account)
        }
        (false, VaultState::Locked | VaultState::LoggedOut) => tr!(
            "Already logged in as {account}. The vault is locked; `{command}` opens it.\n",
            account = account,
            command = in_vault("chaveiro vault unlock", chosen)
        ),
    }
}

/// `chaveiro vault quick-unlock [status]`.
#[must_use]
pub fn quick_unlock_status(style: Style, held: &VaultQuickUnlock) -> String {
    let (state, tone) = match (held.enabled, &held.unusable) {
        (false, _) => (tr!("quick unlock state" => "off"), Tone::Dim),
        (true, Some(_)) => (tr!("quick unlock state" => "on, unusable"), Tone::Warning),
        (true, None) => (tr!("quick unlock state" => "on"), Tone::Good),
    };
    let mut rows = vec![(tr!("row label" => "state"), style.paint(tone, state))];
    if let Some(reason) = &held.unusable {
        rows.push((tr!("row label" => "why"), without_disguises(reason)));
    }
    if let Some(seconds) = held.expires_in_seconds {
        rows.push((
            tr!("row label" => "expires"),
            tr!("in {time}; then it is off until turned on", time = human_duration(seconds)),
        ));
    }
    if held.needs_password_first {
        rows.push((
            tr!("row label" => "password"),
            tr!("needed once since the agent started").to_owned(),
        ));
    }
    rows.push((tr!("row label" => "max age"), human_duration(held.max_age_seconds)));
    // Only where the choice exists: the agent reports a key variant on Touch ID, and the
    // setting is on only where someone asked for it.
    if held.login_password || held.key_login_password.is_some() {
        rows.push((tr!("row label" => "login password"), login_password_line(held)));
    }
    match &held.unavailable {
        Some(reason) => rows.push((
            tr!("row label" => "here"),
            style.paint(Tone::Warning, &without_disguises(reason)),
        )),
        None => rows.push((
            tr!("row label" => "here"),
            tr!("{mechanism} is ready", mechanism = Mechanism::of_this_system().name()),
        )),
    }
    let mut out = format!("{}\n", style.paint(Tone::Strong, tr!("quick unlock")));
    write_rows(&mut out, style, &rows);
    out
}

/// What the status row of the Mac's login password says: the setting, and when the key held
/// was made otherwise, that and how to bring the key to the setting.
fn login_password_line(held: &VaultQuickUnlock) -> String {
    let short = |on: bool| -> String {
        if on {
            tr!("setting value" => "on").to_owned()
        } else {
            tr!("setting value" => "off").to_owned()
        }
    };
    let meaning = |on: bool| -> String {
        if on {
            tr!("on: the Mac's login password also unlocks the vault").to_owned()
        } else {
            tr!("off: fingerprints only").to_owned()
        }
    };
    match held.key_login_password {
        Some(key) if key != held.login_password => tr!(
            "set to {setting}, but the key held is {key}; turn quick unlock on again to apply it",
            setting = short(held.login_password),
            key = short(key)
        ),
        Some(key) => meaning(key),
        None => meaning(held.login_password),
    }
}

/// `chaveiro vault quick-unlock enable`, once the agent turned it on.
#[must_use]
pub fn quick_unlock_enabled(held: &VaultQuickUnlock) -> String {
    tr!(
        "Quick unlock is on: the vault unlocks with {mechanism}. It turns off in {time}; turn it \
         on again with the master password.\n",
        mechanism = Mechanism::of_this_system().name(),
        time = human_duration(held.expires_in_seconds.unwrap_or(held.max_age_seconds))
    )
}

/// `chaveiro vault quick-unlock disable`.
#[must_use]
pub fn quick_unlock_disabled() -> String {
    tr!(
        "Quick unlock is off and its {mechanism} key is deleted.\n",
        mechanism = Mechanism::of_this_system().name()
    )
}

/// `chaveiro vault keepass create`: the new file, what else it needs to open, and how to
/// have the agent serve it.
#[must_use]
pub fn keepass_created(created: &KeepassCreated) -> String {
    let mut text = keepass_made(created);
    text.push_str(tr!(
        "For the agent to serve it, put these lines in the configuration and restart the agent:\n"
    ));
    text.push_str("[vault]\n");
    text.push_str(&keepass_settings_lines(created));
    text
}

/// [`keepass_created`] for an agent that already has a vault: a second `[vault]` table would
/// not load, so the database takes a table of its own, under `name`.
#[must_use]
pub fn keepass_created_beside(created: &KeepassCreated, name: &str) -> String {
    let mut text = keepass_made(created);
    text.push_str(tr!(
        "The agent already has a vault. For it to serve this one too, give each a table of its \
         own: rename `[vault]`, if the configuration has it, to `[vaults.default]`, add these \
         lines and restart the agent:\n"
    ));
    text.push_str(&format!("[vaults.{name}]\n"));
    text.push_str(&keepass_settings_lines(created));
    text
}

/// What the table of a new database holds, whatever it is named.
fn keepass_settings_lines(created: &KeepassCreated) -> String {
    let mut lines = format!("kind = \"keepass\"\npath = {}\n", toml_string(&created.path));
    if let Some(key_file) = &created.key_file {
        lines.push_str(&format!("key_file = {}\n", toml_string(key_file)));
    }
    lines
}

/// As [`keepass_created`], with `--save`: the agent added the database to `config_file` and
/// opened it.
#[must_use]
pub fn keepass_created_and_saved(created: &KeepassCreated, config_file: &str) -> String {
    let mut text = keepass_made(created);
    text.push_str(&tr!(
        "Added it to {path} as the vault. Unlock it with `chaveiro vault unlock`.\n",
        path = config_file
    ));
    text
}

/// The new database, and its key file.
fn keepass_made(created: &KeepassCreated) -> String {
    let mut text = tr!(
        "Created the KeePass database {path} ({key_derivation}).\n",
        path = created.path,
        key_derivation = created.key_derivation
    );
    if let Some(key_file) = &created.key_file {
        text.push_str(&key_file_line(key_file, created.key_file_created));
    }
    text
}

/// A history limit in words: `none` for -1, else the count.
fn history_limit_words(limit: i64, bytes: bool) -> String {
    if limit < 0 {
        return tr!("no limit").to_owned();
    }
    if bytes {
        // Whole MiB are named as such; anything else in bytes, so the number stays exact.
        const MIB: i64 = 1024 * 1024;
        if limit % MIB == 0 {
            return format!("{} MiB", limit / MIB);
        }
        return format!("{limit} B");
    }
    limit.to_string()
}

/// `chaveiro vault keepass settings`: the settings of the database, one per line. Names and
/// numbers only; the file holds no secret among them.
#[must_use]
pub fn keepass_settings(settings: &KeepassSettings) -> String {
    let on_off = |on: bool| if on { tr!("on") } else { tr!("off") };
    let bin = match (&settings.recycle_bin_group, settings.recycle_bin) {
        (Some(group), true) => tr!("on, in {group}", group = group),
        (None, true) => tr!("on, the folder is made on the first delete").to_owned(),
        (_, false) => on_off(false).to_owned(),
    };
    let rows = [
        (tr!("Database"), settings.path.clone()),
        (tr!("Format"), settings.format.clone()),
        (tr!("Name"), settings.name.clone()),
        (tr!("Description"), settings.description.clone()),
        (tr!("Cipher"), settings.cipher.clone()),
        (tr!("Compression"), settings.compression.clone()),
        (tr!("Key derivation"), settings.key_derivation.clone()),
        (tr!("Recycle bin"), bin),
        (tr!("Versions kept"), history_limit_words(settings.history_max_items, false)),
        (tr!("History size"), history_limit_words(settings.history_max_size, true)),
    ];
    let width = rows.iter().map(|(label, _)| label.chars().count()).max().unwrap_or(0);
    let mut text = String::new();
    for (label, value) in rows {
        let padding = " ".repeat(width - label.chars().count());
        // The names and the description are what the file holds.
        let _ = writeln!(text, "{label}:{padding} {}", without_disguises(&value));
    }
    text
}

/// `chaveiro vault keepass settings <option>...`: what changed, and what it means.
#[must_use]
pub fn keepass_settings_changed(answer: &KeepassSettingsChanged, chosen: Option<&str>) -> String {
    let mut text = tr!(
        "Changed {settings} of {path}.\n",
        settings = answer.changed.join(", "),
        path = answer.settings.path
    );
    text.push_str(&keepass_settings(&answer.settings));
    if answer.prunes_history {
        text.push_str(tr!(
            "A lower limit deletes the older versions of an item the next time it is saved.\n"
        ));
    }
    if answer.changed.iter().any(|setting| setting == "recycle-bin-group") {
        // As KeePassXC does: nothing moves, so the old bin's items are not deleted items.
        text.push_str(tr!(
            "What the old recycle bin held stays in its folder, which is an ordinary folder now.\n"
        ));
    }
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// Appends to the answer of a write that the server holds it although this device's copy
/// does not show it yet, when syncing reported a `problem`.
fn push_sync_problem(text: &mut String, problem: Option<&str>, chosen: Option<&str>) {
    if let Some(problem) = problem {
        text.push_str(&tr!(
            "The server has it, but this device does not show it yet: {problem}. \
             `{sync_command}` brings it.\n",
            problem = without_disguises(problem),
            sync_command = in_vault("chaveiro vault sync", chosen)
        ));
    }
}

/// `chaveiro vault keepass change-key`: what changed, and what the configuration and quick
/// unlock need now.
#[must_use]
pub fn keepass_key_changed(changed: &KeepassKeyChanged, chosen: Option<&str>) -> String {
    let mut text = if changed.password_changed {
        tr!("Changed the master password of {path}.\n", path = changed.path)
    } else {
        tr!("Changed the key file of {path}; the master password stays.\n", path = changed.path)
    };
    match &changed.key_file {
        Some(key_file) => text.push_str(&key_file_line(key_file, changed.key_file_created)),
        None if changed.key_file_changed => {
            text.push_str(tr!("It opens without a key file now.\n"));
        }
        None => {}
    }
    if changed.key_file_changed {
        match &changed.key_file {
            Some(key_file) => text.push_str(&tr!(
                "Set key_file = {key_file} in the configuration, in the table of this database, \
                 before the agent next starts: it opens the database with the old key file until then.\n",
                key_file = toml_string(key_file)
            )),
            None => text.push_str(tr!(
                "Remove key_file from the table of this database in the configuration before the \
                 agent next starts.\n"
            )),
        }
    }
    if changed.quick_unlock_turned_off {
        text.push_str(&tr!(
            "Quick unlock is off: it held the old key. `{command}` turns it on again.\n",
            command = in_vault("chaveiro vault quick-unlock enable", chosen)
        ));
    }
    if changed.vault_locked {
        text.push_str(&tr!(
            "The vault is locked: `{command}` opens it with the new key.\n",
            command = in_vault("chaveiro vault unlock", chosen)
        ));
    }
    if let Some(directory) = &changed.old_copies {
        text.push_str(&tr!(
            "The copies of the database from before still open with the old key. Delete them if \
             somebody else may have it: {directory}\n",
            directory = directory
        ));
    }
    text
}

/// The line about a database's key file; one made now carries the warning that the
/// database does not open without it.
fn key_file_line(key_file: &str, created: bool) -> String {
    if created {
        tr!(
            "Made the key file {key_file}. Keep a copy somewhere safe: without it the database \
             does not open.\n",
            key_file = key_file
        )
    } else {
        tr!("It also opens with the key file {key_file}.\n", key_file = key_file)
    }
}

/// `text` as a TOML basic string, for a line the user copies into the configuration.
fn toml_string(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        match character {
            '"' => quoted.push_str("\\\""),
            '\\' => quoted.push_str("\\\\"),
            control if control.is_control() => {
                let _ = write!(quoted, "\\u{:04X}", u32::from(control));
            }
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

/// `chaveiro vault sync`.
#[must_use]
pub fn vault_synced(vault: &VaultStatus) -> String {
    tr!("Vault synced: {keys} at hand.\n", keys = ssh_keys_of_the_vault(vault.ssh_keys))
}

/// `chaveiro vault approve`: each vault now trusted with the source it reads, and whether
/// the next start trusts them too.
#[must_use]
pub fn vault_sources_approved(approved: &VaultSourceApproved) -> String {
    let mut text = String::new();
    for source in &approved.approved {
        text.push_str(&tr!(
            "Approved the vault {vault}, which reads {source}.\n",
            vault = without_disguises(&source.vault),
            source = without_disguises(&source.source)
        ));
    }
    if approved.recorded {
        text.push_str(tr!("The baseline of the configuration names them now.\n"));
    } else {
        text.push_str(tr!(
            "Trusted until the agent stops: the baseline of the configuration does not name \
             every one of them, and `chaveiro reload` on a device with a dialog approves the \
             rest.\n"
        ));
    }
    text
}

/// What a write did, for [`vault_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// `vault add`, of the kind of item named.
    Created(&'static str),
    /// `vault edit`.
    Edited,
    /// `vault rm`.
    Trashed,
    /// `vault restore`.
    Restored,
}

/// `chaveiro vault add`, `edit`, `rm` and `restore`. `generated` when the password was
/// made here: it is not printed, and `vault get` reads it back.
#[must_use]
pub fn vault_written(
    written: Written,
    answer: &VaultWritten,
    generated: bool,
    chosen: Option<&str>,
) -> String {
    let short_id = short_item_id(&answer.item_id);
    let item = &without_disguises(&answer.item);
    let mut text = match written {
        Written::Created(kind) => tr!(
            "Saved the new {kind} {item} ({short_id}).",
            kind = kind,
            item = item,
            short_id = short_id
        ),
        Written::Edited => {
            tr!("Saved the changes to {item} ({short_id}).", item = item, short_id = short_id)
        }
        // A database with no recycle bin deletes: there is nothing to restore from, so the
        // answer must not name `vault restore`.
        Written::Trashed if answer.deleted_for_good => tr!(
            "Deleted {item} ({short_id}) for good; it cannot be restored.",
            item = item,
            short_id = short_id
        ),
        // The command is a placeholder: the catalog check refuses a message that names one
        // argument twice, and the command is not translated anyway.
        Written::Trashed => tr!(
            "Moved {item} ({short_id}) to the trash; `{restore_command}` brings it back.",
            item = item,
            short_id = short_id,
            restore_command = in_vault(&format!("chaveiro vault restore {short_id}"), chosen)
        ),
        Written::Restored => {
            tr!(
                "Brought {item} ({short_id}) back from the trash.",
                item = item,
                short_id = short_id
            )
        }
    };
    let get_command = in_vault(&format!("chaveiro vault get {short_id}"), chosen);
    match (generated, &answer.sync_problem) {
        (true, None) => text.push_str(&tr!(
            " Its password was generated: `{get_command}` prints it.",
            get_command = get_command
        )),
        // `vault get` reads this device's copy, which does not hold the password yet.
        (true, Some(_)) => text.push_str(&tr!(
            " Its password was generated: run `{sync_command}`, then `{get_command}` prints it.",
            sync_command = in_vault("chaveiro vault sync", chosen),
            get_command = get_command
        )),
        (false, _) => {}
    }
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// `chaveiro vault folder list`: the folders `trash` picked, with how many items each holds
/// with the folders under it. The paths are the ones the other folder commands take.
#[must_use]
pub fn vault_folders(style: Style, folders: &[VaultFolder], trash: bool) -> String {
    if folders.is_empty() {
        return if trash {
            tr!("The recycle bin holds no folders.\n").to_owned()
        } else {
            tr!("The database has no folders.\n").to_owned()
        };
    }
    let header = [tr!("column title" => "FOLDER"), tr!("column title" => "ITEMS")];
    let mut rows = vec![header_row(&header)];
    for folder in folders {
        rows.push(vec![
            (folder.path.clone(), Some(Tone::Strong)),
            (folder.items.to_string(), None),
        ]);
    }
    table(style, &rows)
}

/// What a folder write did, for [`vault_folder_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolderChange {
    /// `vault folder create`.
    Created,
    /// `vault folder rename`.
    Renamed,
    /// `vault folder move`.
    Moved,
    /// `vault folder remove`.
    Removed,
    /// `vault folder restore`.
    Restored,
}

/// `command` for the vault `--vault` chose, so that a copied hint acts on the same one; as it
/// is when none was named.
pub(crate) fn in_vault(command: &str, chosen: Option<&str>) -> String {
    match chosen {
        Some(name) => format!("{command} --vault {}", command_word(&without_disguises(name))),
        None => command.to_owned(),
    }
}

/// `text` as one word of a command the user may copy: quoted when it holds anything a shell
/// splits or expands, which a folder name may.
fn command_word(text: &str) -> String {
    let plain = !text.is_empty()
        && text.chars().all(|character| {
            character.is_alphanumeric() || matches!(character, '/' | '_' | '-' | '.')
        });
    if plain {
        return text.to_owned();
    }
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    for character in text.chars() {
        if matches!(character, '"' | '\\' | '$' | '`') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
}

/// `chaveiro vault folder create`, `rename`, `move`, `remove` and `restore`.
#[must_use]
pub fn vault_folder_written(
    change: FolderChange,
    answer: &VaultFolderWritten,
    chosen: Option<&str>,
) -> String {
    let folder = &without_disguises(&answer.folder);
    // The agent always says where the folder is now unless it deleted it; the old path is
    // the fallback for an answer that does not.
    let now_at = &without_disguises(answer.now_at.as_deref().unwrap_or(folder));
    let count = u64::from(answer.items);
    let mut text = match change {
        FolderChange::Created => tr!("Made the folder {folder}.", folder = folder),
        // An account's folder is only deleted: the answer must not speak of its items going.
        FolderChange::Removed if answer.items_kept => trn!(
            "Deleted the folder {folder}; its {count} item is kept, in no folder.",
            "Deleted the folder {folder}; its {count} items are kept, in no folder.",
            count,
            folder = folder,
            count = answer.items
        ),
        FolderChange::Renamed => {
            tr!("Renamed the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
        }
        FolderChange::Moved => {
            tr!("Moved the folder {folder} to {now_at}.", folder = folder, now_at = now_at)
        }
        // A database with no recycle bin deletes: there is nothing to restore from, so the
        // answer must not name `vault folder restore`.
        FolderChange::Removed if answer.deleted_for_good => trn!(
            "Deleted the folder {folder} and its {count} item for good; it cannot be restored.",
            "Deleted the folder {folder} and its {count} items for good; it cannot be restored.",
            count,
            folder = folder,
            count = answer.items
        ),
        // The command is a placeholder: the catalog check refuses a message that names one
        // argument twice, and the command is not translated anyway.
        FolderChange::Removed => trn!(
            "Moved the folder {folder} and its {count} item to the recycle bin; \
             `{restore_command}` brings it back.",
            "Moved the folder {folder} and its {count} items to the recycle bin; \
             `{restore_command}` brings it back.",
            count,
            folder = folder,
            count = answer.items,
            restore_command = in_vault(
                &format!("chaveiro vault folder restore {}", command_word(now_at)),
                chosen
            )
        ),
        FolderChange::Restored => tr!(
            "Brought the folder {folder} back from the recycle bin; it is now {now_at}.",
            folder = folder,
            now_at = now_at
        ),
    };
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// What a history write did, for [`vault_history_written`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryChange {
    /// `vault history restore`.
    Restored,
    /// `vault history remove`.
    Removed,
}

/// `chaveiro vault history <item>`: the earlier versions, oldest first, with when each was
/// saved in local time and the fields it differs from the item in. A version never shows a
/// value, only which fields would change if it were restored.
#[must_use]
pub fn vault_history(style: Style, history: &VaultHistory, offsets: &dyn UtcOffsets) -> String {
    if history.versions.is_empty() {
        let item = without_disguises(&history.item);
        return tr!("{item} has no earlier versions.\n", item = item);
    }
    let header = [
        tr!("column title" => "VERSION"),
        tr!("column title" => "SAVED"),
        tr!("column title" => "DIFFERS IN"),
    ];
    let mut rows = vec![header_row(&header)];
    for version in &history.versions {
        let saved = version
            .saved
            .as_deref()
            .and_then(parse_rfc3339_utc)
            .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
            .map(|since_epoch| since_epoch.as_secs())
            .map_or_else(|| "-".to_owned(), |seconds| seconds_words(seconds, offsets));
        let differs = if version.differs.is_empty() {
            tr!("nothing: it equals the item").to_owned()
        } else {
            version.differs.iter().map(history_field_words).collect::<Vec<_>>().join(", ")
        };
        rows.push(vec![
            (version.number.to_string(), Some(Tone::Strong)),
            (saved, None),
            (differs, None),
        ]);
    }
    table(style, &rows)
}

/// `seconds` since the Unix epoch as a time of day here, or in UTC when the system does not
/// say how far here is from it.
fn seconds_words(seconds: u64, offsets: &dyn UtcOffsets) -> String {
    match offsets.utc_offset_at(seconds) {
        Some(offset) => local_time_words(seconds, offset),
        None => utc_time_words(seconds),
    }
}

/// `chaveiro vault history restore` and `remove`: what the write did to the versions.
#[must_use]
pub fn vault_history_written(
    change: HistoryChange,
    answer: &VaultHistoryWritten,
    chosen: Option<&str>,
) -> String {
    let item = without_disguises(&answer.item);
    let mut text = match (change, answer.number) {
        (HistoryChange::Restored, number) => tr!(
            "Restored version {number} of {item}. The item as it was is now version {versions}, \
             so restoring that one undoes this.",
            number = number.unwrap_or_default(),
            item = item,
            versions = answer.versions
        ),
        (HistoryChange::Removed, Some(number)) => trn!(
            "Deleted version {number} of {item} for good; {versions} earlier version remains.",
            "Deleted version {number} of {item} for good; {versions} earlier versions remain.",
            u64::from(answer.versions),
            number = number,
            item = item,
            versions = answer.versions
        ),
        (HistoryChange::Removed, None) => trn!(
            "Deleted the {count} earlier version of {item} for good.",
            "Deleted the {count} earlier versions of {item} for good.",
            u64::from(answer.removed),
            count = answer.removed,
            item = item
        ),
    };
    text.push('\n');
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// `chaveiro vault trash empty`: what was deleted for good.
#[must_use]
pub fn vault_trash_emptied(answer: &VaultTrashEmptied, chosen: Option<&str>) -> String {
    let items =
        trn!("{count} item", "{count} items", u64::from(answer.items), count = answer.items);
    let folders = trn!(
        "{count} folder",
        "{count} folders",
        u64::from(answer.folders),
        count = answer.folders
    );
    let mut text = if answer.folders == 0 {
        tr!("Deleted {items} from the trash for good; nothing can restore them.", items = items)
    } else {
        tr!(
            "Emptied the recycle bin: deleted {items} and {folders} for good; nothing can \
             restore them.",
            items = items,
            folders = folders
        )
    };
    text.push('\n');
    if answer.left > 0 {
        text.push_str(&trn!(
            "{count} item that cannot be deleted from here stays in the trash.",
            "{count} items that cannot be deleted from here stay in the trash.",
            u64::from(answer.left),
            count = answer.left
        ));
        text.push('\n');
    }
    push_sync_problem(&mut text, answer.sync_problem.as_deref(), chosen);
    text
}

/// `chaveiro vault move`: where the item is now, and where the original went.
#[must_use]
pub fn vault_moved(answer: &VaultMoved) -> String {
    let (to_id, from_id) = (short_item_id(&answer.to_id), short_item_id(&answer.from_id));
    let (to, from) = (without_disguises(&answer.to), without_disguises(&answer.from));
    let item = without_disguises(&answer.item);
    let mut text = if answer.merged {
        tr!(
            "Merged {item} into the item {to_id} of the vault {to}.",
            item = item,
            to = to,
            to_id = to_id
        )
    } else {
        tr!("Moved {item} to the vault {to} ({to_id}).", item = item, to = to, to_id = to_id)
    };
    text.push(' ');
    text.push_str(&if answer.deleted_for_good {
        tr!(
            "The original in {from} ({from_id}) is deleted for good: that database has no recycle bin.",
            from = from,
            from_id = from_id
        )
    } else {
        tr!(
            "The original is in the trash of {from} ({from_id}).",
            from = from,
            from_id = from_id
        )
    });
    text.push('\n');
    if let Some(problem) = &answer.sync_problem {
        text.push_str(&tr!(
            "The server has it, but this device does not show it yet: {problem}.\n",
            problem = without_disguises(problem)
        ));
        // None from an older agent: a guess could send the user to the vault that is in sync.
        for vault in &answer.sync_problem_vaults {
            text.push_str(&tr!(
                "`{sync_command}` brings what changed in {vault}.\n",
                sync_command = in_vault("chaveiro vault sync", Some(vault)),
                vault = without_disguises(vault)
            ));
        }
    }
    text
}

/// `chaveiro vault import`: what was created, or would be, and what the vault does not
/// get.
#[must_use]
pub fn vault_import(report: &VaultImportReport, chosen: Option<&str>) -> String {
    if report.needs_password {
        return tr!("The file is protected with a password.\n").to_owned();
    }
    let counts = &report.counts;
    let mut text = if report.imported {
        vault_imported(report, chosen)
    } else {
        tr!("Vault {vault}: an import would add:\n", vault = without_disguises(&report.vault))
    };
    for line in transfer_count_lines(counts) {
        let _ = writeln!(text, "  {line}");
    }
    if !report.folders.is_empty() {
        let _ = writeln!(
            text,
            "  {}",
            tr!("new folders: {folders}", folders = listed(&report.folders, counts.new_folders))
        );
    }
    if counts.duplicates > 0 {
        let _ = writeln!(
            text,
            "{}",
            tr!(
                "Left out, as the vault has them already ({count}): {names}. --duplicates adds \
                 them as well.",
                count = counts.duplicates,
                names = listed(&report.duplicates, counts.duplicates)
            )
        );
    }
    for left in &report.left_out {
        let _ = writeln!(
            text,
            "{}",
            tr!(
                "Not carried, {what} ({count}): {names}",
                what = transfer_loss_words(left.what),
                count = left.count,
                names = listed(&left.names, left.count)
            )
        );
    }
    text
}

/// `chaveiro vault export`: what the file holds and what it does not.
#[must_use]
pub fn vault_exported(report: &VaultExportReport, unencrypted: bool) -> String {
    let items = report.counts.items();
    let mut text = trn!(
        "Wrote {count} item of the vault {vault} to {file}.\n",
        "Wrote {count} items of the vault {vault} to {file}.\n",
        u64::from(items),
        count = items,
        vault = without_disguises(&report.vault),
        file = without_disguises(&report.file)
    );
    for line in transfer_count_lines(&report.counts) {
        let _ = writeln!(text, "  {line}");
    }
    for left in &report.left_out {
        let _ = writeln!(
            text,
            "{}",
            tr!(
                "Not carried, {what} ({count}): {names}",
                what = transfer_loss_words(left.what),
                count = left.count,
                names = listed(&left.names, left.count)
            )
        );
    }
    if unencrypted {
        let _ = writeln!(
            text,
            "{}",
            tr!("The file is not encrypted: delete it once you have used it.")
        );
    }
    text
}

/// The first line of a finished import, and why this device may not show it yet.
#[must_use]
pub fn vault_imported(report: &VaultImportReport, chosen: Option<&str>) -> String {
    let items = report.counts.items();
    let mut text = trn!(
        "Imported {count} item into the vault {vault}.\n",
        "Imported {count} items into the vault {vault}.\n",
        u64::from(items),
        count = items,
        vault = without_disguises(&report.vault)
    );
    push_sync_problem(&mut text, report.sync_problem.as_deref(), chosen);
    text
}

/// A list of names, with how many more there are than it shows.
fn listed(names: &[String], count: u32) -> String {
    let mut text = without_disguises(&names.join(", "));
    let more = u64::from(count).saturating_sub(names.len() as u64);
    if more > 0 {
        text.push_str(&tr!(", and {more} more", more = more));
    }
    text
}

/// What an import creates, one line per kind that it has.
pub(crate) fn transfer_count_lines(counts: &TransferCounts) -> Vec<String> {
    [
        (tr!("logins"), counts.logins),
        (tr!("secure notes"), counts.notes),
        (tr!("cards"), counts.cards),
        (tr!("identities"), counts.identities),
        (tr!("SSH keys"), counts.ssh_keys),
    ]
    .into_iter()
    .filter(|(_, count)| *count > 0)
    // Counted after the name, which needs no plural form.
    .map(|(kind, count)| format!("{kind}: {count}"))
    .collect()
}

/// What an import does not carry, in words.
pub(crate) fn transfer_loss_words(what: TransferLoss) -> &'static str {
    match what {
        TransferLoss::Attachments => tr!("attachments"),
        TransferLoss::Passkeys => tr!("passkeys"),
        TransferLoss::PasswordHistory => tr!("password history"),
        TransferLoss::Reprompt => tr!("the master password re-prompt"),
        TransferLoss::LinkedField => tr!("linked custom fields"),
        TransferLoss::CheckboxAsText => tr!("checkbox fields, kept as text"),
        TransferLoss::Favorite => tr!("the favorite mark"),
        TransferLoss::UriMatch => tr!("URI match types"),
        TransferLoss::Organization => tr!("organization ownership"),
        TransferLoss::Trashed => tr!("items in the trash"),
        TransferLoss::UnsupportedType => tr!("items of an unsupported type"),
        TransferLoss::Column => tr!("CSV columns"),
        TransferLoss::FieldReference => tr!("items holding a field reference"),
        TransferLoss::Refused => tr!("items the vault does not take"),
        TransferLoss::LooserPolicy => tr!("SSH key settings looser than the default"),
        TransferLoss::OrganizationItem => tr!("items of an organization"),
        TransferLoss::SharedId => tr!("items with the id of another item"),
        TransferLoss::Other => tr!("something a newer agent names"),
    }
}

/// `chaveiro ssh new` and `ssh import`: what was saved, then the public key alone on the
/// last line, ready for an authorized_keys file.
#[must_use]
pub fn ssh_key_created(answer: &VaultSshKeyCreated, chosen: Option<&str>) -> String {
    let short_id = short_item_id(&answer.item_id);
    let VaultSshKeyCreated { item, algorithm, fingerprint, .. } = answer;
    let mut text = tr!(
        "Saved the new {algorithm} key {item} ({short_id}), {fingerprint}.\n",
        algorithm = algorithm,
        item = without_disguises(item),
        short_id = short_id,
        fingerprint = fingerprint
    );
    match (&answer.sync_problem, answer.served) {
        (_, true) => text.push_str(tr!("The agent serves it now. Its public key:\n")),
        // The agent serves what this device's copy holds, which lacks the key yet.
        (Some(problem), false) => text.push_str(&tr!(
            "The server has it, but this device does not show it yet: {problem}. \
             `{sync_command}` brings it, and the agent serves it then. Its public key:\n",
            problem = without_disguises(problem),
            sync_command = in_vault("chaveiro vault sync", chosen)
        )),
        (None, false) => {
            // The agent's own reason, or this program's pointer to where it is told.
            let why =
                answer.not_served.as_deref().unwrap_or_else(|| tr!("`chaveiro status` says why"));
            let why = without_disguises(why);
            text.push_str(&tr!("The agent does not serve it: {why}. Its public key:\n", why = why));
        }
    }
    // The comment at its end is the item's name.
    text.push_str(&without_disguises(&answer.public_key));
    text.push('\n');
    text
}

/// `chaveiro ssh new --source tpm`: what was made, then the public key alone on the last
/// line, ready for an authorized_keys file.
#[must_use]
pub fn tpm_key_created(key: &SshKey, pin: bool) -> String {
    let mut text = tr!(
        "Made the {algorithm} key {name} in the TPM, {fingerprint}. It cannot leave the TPM.\n",
        algorithm = key.algorithm,
        name = key.name,
        fingerprint = key.fingerprint
    );
    if pin {
        text.push_str(tr!("Each signature asks for its PIN in the chaveiro dialog.\n"));
    }
    text.push_str(tr!("The agent serves it now. Its public key:\n"));
    text.push_str(&key.public_key);
    text.push('\n');
    text
}

/// `chaveiro ssh new --source secure-enclave`: what was made and what each signature asks,
/// then the public key alone on the last line.
#[must_use]
pub fn enclave_key_created(key: &SshKey, access: SshEnclaveAccess) -> String {
    let mut text = tr!(
        "Made the {algorithm} key {name} in the Secure Enclave, {fingerprint}. It cannot leave the chip.\n",
        algorithm = key.algorithm,
        name = key.name,
        fingerprint = key.fingerprint
    );
    text.push_str(match access {
        SshEnclaveAccess::Presence => {
            tr!("Each signature asks for Touch ID or the login password.\n")
        }
        SshEnclaveAccess::Biometry => tr!(
            "Each signature asks for Touch ID only, and enrolling another finger makes the key unusable.\n"
        ),
    });
    text.push_str(tr!("The agent serves it now. Its public key:\n"));
    text.push_str(&key.public_key);
    text.push('\n');
    text
}

/// `chaveiro ssh add`: what was written, and the key as it is served.
#[must_use]
pub fn file_key_added(config_file: &str, entry: &str, key: &SshKey) -> String {
    let added = tr!("Added to {file}:\n\n{entry}", file = config_file, entry = entry);
    let served = tr!(
        "The agent serves {name}, {fingerprint}.",
        name = key.name,
        fingerprint = key.fingerprint
    );
    format!("{added}\n{served}\n")
}

/// `chaveiro ssh add` with no agent running: what was written. The caller says how to
/// start the agent.
#[must_use]
pub fn file_key_written(config_file: &str, entry: &str) -> String {
    let added = tr!("Added to {file}:\n\n{entry}", file = config_file, entry = entry);
    format!("{added}\n{}\n", tr!("The agent serves it once it starts."))
}

/// `chaveiro ssh rm` for a key file.
#[must_use]
pub fn file_key_removed(name: &str, path: &str) -> String {
    tr!(
        "Removed the entry {name} from the configuration. The key file {path} stays.\n",
        name = name,
        path = path
    )
}

/// `chaveiro ssh rm` for a Secure Enclave key: the entry, and with it the key, is gone.
#[must_use]
pub fn enclave_key_deleted(name: &str, fingerprint: &str) -> String {
    tr!(
        "Removed the Secure Enclave key {name}, {fingerprint}. The wrapped key was in its entry, \
         so it cannot be made again, and a server that lists its public key no longer lets it in.\n",
        name = name,
        fingerprint = fingerprint
    )
}

/// `chaveiro browser list`. `verified` is false while the vault is locked: its key, which
/// authenticates the list, is not there to check it with.
#[must_use]
pub fn browser_profiles(
    style: Style,
    profiles: &[BrowserProfile],
    verified: bool,
    offsets: &dyn UtcOffsets,
) -> String {
    if profiles.is_empty() {
        return tr!("No browser is paired with the vault.\n").to_owned();
    }
    let header = [
        tr!("column title" => "BROWSER"),
        tr!("column title" => "PAIRED"),
        tr!("column title" => "KEY"),
    ];
    let mut rows = vec![header_row(&header)];
    for profile in profiles {
        rows.push(vec![
            (profile.name.clone(), Some(Tone::Strong)),
            (seconds_words(profile.paired_at, offsets), None),
            (profile.fingerprint.clone(), None),
        ]);
    }
    let mut text = table(style, &rows);
    if !verified {
        text.push_str(tr!("The vault is locked, so this list is not checked yet.\n"));
    }
    text
}

/// `chaveiro browser revoke`.
#[must_use]
pub fn browser_revoked(profile: &BrowserProfile) -> String {
    tr!(
        "Revoked {name}. Its extension gets nothing from the vault until you pair it again.\n",
        name = without_disguises(&profile.name)
    )
}

/// `chaveiro ssh rm`.
#[must_use]
pub fn tpm_key_deleted(name: &str, fingerprint: &str) -> String {
    tr!(
        "Deleted the TPM key {name}, {fingerprint}. A server that lists its public key no \
         longer lets it in.\n",
        name = name,
        fingerprint = fingerprint
    )
}

/// `chaveiro ssh rm` when the TPM's key under the entry's name was not the one the entry
/// listed: only the entry went.
#[must_use]
pub fn tpm_key_entry_removed(name: &str, fingerprint: &str, kept_key_name: &str) -> String {
    tr!(
        "Removed the entry {name}, {fingerprint}. The TPM holds another key under the name \
         {kept}, so it was left in the TPM.\n",
        name = name,
        fingerprint = fingerprint,
        kept = kept_key_name
    )
}

/// `chaveiro vault logout`.
#[must_use]
pub fn vault_logged_out() -> String {
    tr!("Logged out: the account's offline copy, session and API key are off this device.\n")
        .to_owned()
}

/// How the session was opened, as `vault status` says it.
fn login_method_words(method: VaultLoginMethod) -> &'static str {
    match method {
        VaultLoginMethod::Password => tr!("email and master password"),
        VaultLoginMethod::ApiKey => tr!("personal API key, kept to renew the session"),
        // A newer agent's method: this chaveiro has no words for it.
        VaultLoginMethod::Other => tr!("another method"),
    }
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

/// `chaveiro vault lock`.
#[must_use]
pub fn vault_locked(vault: &VaultStatus) -> String {
    match vault.state {
        VaultState::LoggedOut if VaultOffers::of(vault).unavailable() => {
            tr!("The vault is unavailable: there is nothing to lock.\n").to_owned()
        }
        VaultState::LoggedOut => {
            tr!("No account is logged in: there is nothing to lock.\n").to_owned()
        }
        VaultState::Locked | VaultState::Unlocked => tr!("The vault is locked.\n").to_owned(),
    }
}

/// A vault item's kind, in a word or two.
fn item_type_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => tr!("item type" => "login"),
        VaultItemType::SecureNote => tr!("item type" => "note"),
        VaultItemType::Card => tr!("item type" => "card"),
        VaultItemType::Identity => tr!("item type" => "identity"),
        VaultItemType::SshKey => tr!("item type" => "ssh key"),
        VaultItemType::BankAccount => tr!("item type" => "bank account"),
        VaultItemType::DriversLicense => tr!("item type" => "licence"),
        VaultItemType::Passport => tr!("item type" => "passport"),
        VaultItemType::Other => tr!("item type" => "other"),
    }
}

/// `chaveiro vault list [<search>]`. The id is cut to the length `vault get` still takes.
#[must_use]
pub fn vault_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => {
                tr!("No item of the vault matches \"{search}\".\n", search = search)
            }
            None => tr!("The vault has no items.\n").to_owned(),
        };
    }
    items_table(style, items)
}

/// `chaveiro vault list --trash [<search>]`: as [`vault_items`], for the items in the
/// trash.
#[must_use]
pub fn trashed_items(style: Style, items: &[VaultItem], search: Option<&str>) -> String {
    if items.is_empty() {
        return match search {
            Some(search) => {
                tr!("No item in the trash matches \"{search}\".\n", search = search)
            }
            None => tr!("The trash is empty.\n").to_owned(),
        };
    }
    items_table(style, items)
}

/// The table of `items`, with the id cut to the length `vault get` still takes.
fn items_table(style: Style, items: &[VaultItem]) -> String {
    let header = [
        tr!("column title" => "NAME"),
        tr!("column title" => "TYPE"),
        tr!("column title" => "SUBTITLE"),
        tr!("column title" => "ID"),
    ];
    let mut rows = vec![header_row(&header)];
    for item in items {
        let short_id = short_item_id(&item.id);
        rows.push(vec![
            (item.name.clone(), Some(Tone::Strong)),
            (
                if item.reprompt {
                    tr!("{kind} (protected)", kind = item_type_words(item.item_type))
                } else {
                    item_type_words(item.item_type).to_owned()
                },
                None,
            ),
            (item.subtitle.clone().unwrap_or_default(), None),
            (short_id, Some(Tone::Dim)),
        ]);
    }
    table(style, &rows)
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

/// `chaveiro ssh keys`.
#[must_use]
pub fn keys_table(style: Style, keys: &[SshKey]) -> String {
    if keys.is_empty() {
        return no_keys_served(&NoKeys::NothingConfigured);
    }
    // The column exists only when some key has a certificate, so a setup without any reads as
    // it always did.
    let with_certificates = keys.iter().any(|key| key.certificate.is_some());
    let with_sessions = keys.iter().any(|key| key.policy.sign_session != "off");
    let mut header = vec![
        tr!("column title" => "NAME"),
        tr!("column title" => "TYPE"),
        tr!("column title" => "STATE"),
        tr!("column title" => "GATE"),
        tr!("column title" => "RETAIN"),
        tr!("column title" => "ORIGINS"),
    ];
    if with_sessions {
        header.push(tr!("column title" => "SIGN SESSION"));
    }
    if with_certificates {
        header.push(tr!("column title" => "CERTIFICATE"));
    }
    let mut rows = vec![header_row(&header)];
    for key in keys {
        let (state, tone) = match key.state {
            // Nothing locks a key file without a passphrase: the agent just has not read it.
            SshKeyState::Locked if key.passphrase == Some(false) => {
                (tr!("no passphrase").to_owned(), Tone::Dim)
            }
            SshKeyState::Locked => (tr!("key state" => "locked").to_owned(), Tone::Dim),
            SshKeyState::Unlocked { remaining_seconds: Some(seconds) } => {
                (tr!("unlocked {time}", time = human_duration(seconds)), Tone::Good)
            }
            SshKeyState::Unlocked { remaining_seconds: None } => {
                (tr!("key state" => "unlocked").to_owned(), Tone::Good)
            }
            // Nothing to unlock: the device signs, after its own touch or PIN.
            SshKeyState::OnDevice => (tr!("key state" => "on device").to_owned(), Tone::Good),
            SshKeyState::Other => (tr!("key state" => "unknown").to_owned(), Tone::Dim),
        };
        let mut row = vec![
            (key.name.clone(), Some(Tone::Strong)),
            (key.algorithm.clone(), None),
            (state, Some(tone)),
            (key.policy.gate.clone(), None),
            (key.policy.retain.clone(), None),
            (key.policy.origins.join(", "), None),
        ];
        if with_sessions {
            row.push((key.policy.sign_session.clone(), None));
        }
        if with_certificates {
            row.push(certificate_cell(key.certificate.as_ref()));
        }
        rows.push(row);
    }
    table(style, &rows)
}

/// What the CERTIFICATE column says of a key: who it is for and until when, or why the
/// daemon does not offer it. A dash for a key without one.
fn certificate_cell(certificate: Option<&SshKeyCertificate>) -> (String, Option<Tone>) {
    let Some(certificate) = certificate else {
        return ("-".to_owned(), Some(Tone::Dim));
    };
    let Some(details) = &certificate.details else {
        return (tr!("certificate" => "unusable").to_owned(), Some(Tone::Warning));
    };
    let who = if details.principals.is_empty() {
        tr!("any user").to_owned()
    } else {
        details.principals.join(",")
    };
    let end = |until: Option<u64>| until.map_or_else(|| tr!("no end").to_owned(), utc_time_words);
    match certificate.state {
        SshKeyCertificateState::Offered => {
            (tr!("{who} until {end}", who = who, end = end(details.valid_before)), Some(Tone::Good))
        }
        SshKeyCertificateState::Expired => (
            tr!("{who} expired {end}", who = who, end = end(details.valid_before)),
            Some(Tone::Warning),
        ),
        SshKeyCertificateState::NotYetValid => (
            tr!("{who} from {start}", who = who, start = utc_time_words(details.valid_after)),
            Some(Tone::Warning),
        ),
        // `Unusable`, and a state of a daemon newer than this client.
        _ => (tr!("certificate" => "unusable").to_owned(), Some(Tone::Warning)),
    }
}

/// Why `chaveiro ssh keys` has no key to list, as far as the agent says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoKeys {
    /// Nothing is configured: add a key.
    NothingConfigured,
    /// This many configured keys failed to load, which adding one more does not fix.
    Failed(usize),
    /// A vault is locked: its keys appear once it is unlocked. Its name when the agent has
    /// several, as in the next two.
    VaultLocked(Option<String>),
    /// Nobody is logged in to a vault.
    VaultLoggedOut(Option<String>),
    /// A vault is a file the agent cannot read: there is nobody to log in to.
    VaultUnavailable(Option<String>),
}

/// Subjects that an agent older than [`Problem::kind`] gives to problems that are not about
/// a key: the daemon's protection, and what a reload cannot change in a running daemon.
const SUBJECTS_OF_AN_OLDER_AGENT_NOT_ABOUT_A_KEY: [&str; 3] =
    ["hardening", "agent.prompter", "vault.server"];

/// Whether `problem` is why a configured key is not served: the key failed to load, or the
/// vault that holds it did not open. Notices about the agent's protection or about a
/// setting a reload could not apply are not.
///
/// An agent that sets a kind is believed whatever the subject says: a key can be named
/// `hardening`. One that does not is judged by its subject, the one guess left, so a key
/// with such a name that failed to load goes uncounted for an agent that old.
fn is_a_key_that_failed(problem: &Problem) -> bool {
    match problem.kind {
        Some(ProblemKind::Key | ProblemKind::Vault) => true,
        Some(_) => false,
        None => !SUBJECTS_OF_AN_OLDER_AGENT_NOT_ABOUT_A_KEY.contains(&problem.subject.as_str()),
    }
}

/// How many of `problems` are configured keys that did not load.
fn failed_keys(problems: &[Problem]) -> usize {
    problems.iter().filter(|problem| is_a_key_that_failed(problem)).count()
}

impl NoKeys {
    /// Why the daemon that reports `status` serves no key: keys of the configuration that
    /// failed to load, a vault that has to be unlocked or logged in to before its keys
    /// appear, or nothing configured.
    #[must_use]
    pub fn of(status: &DaemonStatus) -> Self {
        let failed = failed_keys(&status.problems);
        if failed > 0 {
            return Self::Failed(failed);
        }
        let several = status.vaults.len() > 1;
        let rows = status.vaults.iter().map(|row| (Some(&row.name), &row.status));
        // An agent older than the rows has only the one.
        let only = status.vault.iter().filter(|_| status.vaults.is_empty());
        let vaults: Vec<_> = rows.chain(only.map(|vault| (None, vault))).collect();
        let first = |wanted: &dyn Fn(&VaultStatus) -> bool| {
            let (name, _) = vaults.iter().find(|(_, vault)| wanted(vault))?;
            Some(name.filter(|_| several).cloned())
        };
        if let Some(name) = first(&|vault| vault.state == VaultState::Locked) {
            Self::VaultLocked(name)
        } else if let Some(name) = first(&|vault| VaultOffers::of(vault).unavailable()) {
            Self::VaultUnavailable(name)
        } else if let Some(name) = first(&|vault| vault.state == VaultState::LoggedOut) {
            Self::VaultLoggedOut(name)
        } else {
            Self::NothingConfigured
        }
    }
}

/// The next step when nothing is configured, said by `ssh keys` and by `status`.
fn add_a_key_words() -> &'static str {
    tr!("No SSH keys are served. Add a key file with `chaveiro ssh add <file>`.")
}

/// `chaveiro ssh keys` when no key is served.
#[must_use]
pub fn no_keys_served(why: &NoKeys) -> String {
    match why {
        NoKeys::NothingConfigured => {
            format!("{} {}\n", add_a_key_words(), tr!("`chaveiro status` shows where the file is."))
        }
        NoKeys::Failed(problems) => trn!(
            "No SSH keys are served: the agent reported {count} problem loading the \
             configured keys. `chaveiro status` shows it.\n",
            "No SSH keys are served: the agent reported {count} problems loading the \
             configured keys. `chaveiro status` shows them.\n",
            *problems as u64,
            count = problems
        ),
        NoKeys::VaultLocked(vault) => tr!(
            "No SSH keys are served yet: the vault is locked, and its keys appear once it is \
             unlocked. Run `{command}`.\n",
            command = in_vault("chaveiro vault unlock", vault.as_deref())
        ),
        NoKeys::VaultLoggedOut(vault) => tr!(
            "No SSH keys are served yet: nobody is logged in to the vault, and its keys appear \
             after a login. Run `{command}`.\n",
            command = in_vault("chaveiro vault login", vault.as_deref())
        ),
        NoKeys::VaultUnavailable(vault) => tr!(
            "No SSH keys are served yet: the vault is unavailable, and its keys appear once the \
             agent can read it. `{command}` says why.\n",
            command = in_vault("chaveiro vault", vault.as_deref())
        ),
    }
}

/// `chaveiro ssh keys --public`: one `authorized_keys` line per key.
#[must_use]
pub fn public_keys(keys: &[SshKey]) -> String {
    keys.iter().map(|key| without_disguises(&key.public_key) + "\n").collect()
}

const fn outcome_word(outcome: AuditOutcome) -> (&'static str, Tone) {
    let tone = match outcome {
        AuditOutcome::Allowed => Tone::Good,
        AuditOutcome::Denied | AuditOutcome::Refused => Tone::Bad,
        // Written by a newer agent: not known to be good or bad.
        AuditOutcome::Failed | AuditOutcome::Unknown => Tone::Warning,
    };
    (outcome.as_str(), tone)
}

/// `2026-12-07T17:09:14.123Z` in local time with the offset of that instant, without the
/// year and the fraction, which say little in a list of recent entries:
/// `12-07 14:09:14 UTC-03:00`. Without an offset it is the UTC time, `12-07 17:09:14 UTC`.
/// Anything that does not read as a log timestamp is shown as it is.
fn short_time(time: &str, offsets: &dyn UtcOffsets) -> String {
    let Some(unix_seconds) = parse_rfc3339_utc(time)
        .and_then(|instant| instant.duration_since(UNIX_EPOCH).ok())
        .map(|since_epoch| since_epoch.as_secs())
    else {
        return time.to_owned();
    };
    let words = match offsets.utc_offset_at(unix_seconds) {
        Some(offset) => local_time_words(unix_seconds, offset),
        None => utc_time_words(unix_seconds),
    };
    words.get(5..).unwrap_or(&words).to_owned()
}

/// `chaveiro log`: one line per record, oldest first. Times are local, each with the offset
/// from UTC it was written under, so that a change to summer time does not reorder them.
#[must_use]
pub fn audit_table(style: Style, records: &[AuditRecord], offsets: &dyn UtcOffsets) -> String {
    if records.is_empty() {
        return tr!("The audit log is empty.\n").to_owned();
    }
    let header = [
        tr!("column title" => "TIME"),
        tr!("column title" => "RESULT"),
        tr!("column title" => "WHAT"),
        tr!("column title" => "KEY"),
        tr!("column title" => "FOR"),
        tr!("column title" => "FROM"),
        tr!("column title" => "HOW"),
        tr!("column title" => "BY"),
    ];
    let mut rows = vec![header_row(&header)];
    for record in records {
        let event = &record.event;
        let (outcome, tone) = outcome_word(event.outcome);
        let purpose = match (&event.purpose, &event.host) {
            (Some(purpose), Some(host)) => {
                tr!("{purpose} at {host}", purpose = purpose, host = host)
            }
            (Some(purpose), None) => purpose.clone(),
            (None, Some(host)) => host.clone(),
            (None, None) => "-".to_owned(),
        };
        let purpose = match &event.program {
            Some(program) => {
                tr!("{purpose} for {program}", purpose = purpose, program = program)
            }
            None => purpose,
        };
        // An allowed use shows how it was approved; anything else shows why not.
        let how = event.reason.clone().or_else(|| event.approval.clone());
        let by =
            event.process.as_ref().map(|process| format!("{} ({})", process.name, process.pid));
        let dash = || "-".to_owned();
        rows.push(vec![
            (short_time(&record.time, offsets), Some(Tone::Dim)),
            (outcome.to_owned(), Some(tone)),
            (event.action.as_str().to_owned(), None),
            (event.subject.clone().unwrap_or_else(dash), Some(Tone::Strong)),
            (purpose, None),
            (event.origin.clone().unwrap_or_else(dash), None),
            (how.unwrap_or_else(dash), None),
            (by.unwrap_or_else(dash), Some(Tone::Dim)),
        ]);
    }
    let mut out = table(style, &rows);
    let refused_for_want_of_a_dialog = records.iter().any(|record| {
        record.event.action == AuditAction::Sign
            && record.event.outcome == AuditOutcome::Refused
            && record.event.reason.as_deref() == Some("no-prompter")
    });
    if refused_for_want_of_a_dialog {
        out.push_str(&style.paint(
            Tone::Dim,
            tr!(
                "\nno-prompter: no dialog could open. A key file: `chaveiro ssh unlock <key>` asks \
                 for the passphrase in a terminal; a key with gate = \"none\" then signs \
                 unattended. A key of the vault: `chaveiro vault unlock` asks for the master \
                 password in a terminal; a key whose item says `chaveiro.gate` = `none` then \
                 signs unattended.\n"
            ),
        ));
    }
    out
}

/// `chaveiro log --json`: the records as JSON Lines, the format of the log file.
#[must_use]
pub fn audit_json_lines(records: &[AuditRecord]) -> String {
    records
        .iter()
        .filter_map(|record| serde_json::to_string(record).ok())
        .map(|line| line + "\n")
        .collect()
}

/// How much of a hash the report shows: enough to find it in the system log, which has it
/// whole, without a line of 64 digits.
const SHOWN_HASH_DIGITS: usize = 16;

fn shown_hash(hash: &str) -> String {
    // Whoever edited the log wrote what stands where the hash should.
    let hash = without_disguises(hash);
    match hash.get(..SHOWN_HASH_DIGITS) {
        Some(start) if hash.len() > SHOWN_HASH_DIGITS => format!("{start}..."),
        _ => hash,
    }
}

/// What `chaveiro log` says when the hash chain of the audit log breaks: one paragraph per
/// place, naming the file and the line and the hash each side expected. Empty when the chain
/// holds.
#[must_use]
pub fn audit_chain_report(style: Style, breaks: &[AuditChainBreak]) -> String {
    if breaks.is_empty() {
        return String::new();
    }
    // Only this sentence is worded for the reader's language. The line under it for each
    // break has the form of a diagnostic, `expected … | received: …`, which stays English
    // whatever the language (see docs/configuration.md#language), with the file, the line
    // and the hashes a bug report needs.
    let headline = trn!(
        "The audit log was changed after it was written: its hash chain breaks in {count} place.",
        "The audit log was changed after it was written: its hash chain breaks in {count} places.",
        breaks.len() as u64,
        count = breaks.len()
    );
    let mut out = style.paint(Tone::Bad, &format!("{headline}\n"));
    for found in breaks {
        let at = match found.line {
            Some(line) => format!("{} line {line}", found.file),
            None => format!("{} end", found.file),
        };
        let expected = shown_hash(&found.expected);
        let seen = found.found.as_deref().map_or_else(|| "none".to_owned(), shown_hash);
        let what = match found.problem {
            AuditChainProblem::Mismatch => format!(
                "expected the hash of the line before it to be {expected} | received: {seen} \
                 (the line before it was edited, or lines between them were removed)"
            ),
            AuditChainProblem::Missing => format!(
                "expected the hash of the line before it to be {expected} | received: no hash \
                 (cut out: the lines before it carry one)"
            ),
            AuditChainProblem::Tail => format!(
                "expected the newest line to hash to {expected}, the one the agent wrote last | \
                 received: {seen} (lines were cut off the end of the log, or it was replaced)"
            ),
            AuditChainProblem::Unknown => format!(
                "expected {expected} | received: {seen} (a newer agent reports a problem this \
                 chaveiro does not know)"
            ),
        };
        out.push_str(&format!("  {at}: {what}\n"));
    }
    out
}

/// `chaveiro ssh lock`.
#[must_use]
pub fn locked(key: Option<&str>, locked: u32) -> String {
    match (key, locked) {
        (Some(key), 0) => tr!("{key} was already locked.\n", key = key),
        (Some(key), _) => tr!("Locked {key}.\n", key = key),
        (None, 0) => tr!("No key was unlocked.\n").to_owned(),
        (None, locked) => trn!(
            "Locked {count} key.\n",
            "Locked {count} keys.\n",
            u64::from(locked),
            count = locked
        ),
    }
}

/// `chaveiro ssh unlock`.
#[must_use]
pub fn ssh_unlocked(key: &str, already: bool, remaining_seconds: Option<u64>) -> String {
    let key = without_disguises(key);
    match (already, remaining_seconds) {
        (true, Some(seconds)) => tr!(
            "{key} was already unlocked, for {time} more.\n",
            key = key,
            time = human_duration(seconds)
        ),
        (true, None) => tr!("{key} was already unlocked, until it is locked.\n", key = key),
        (false, Some(0)) => tr!(
            "The passphrase of {key} was right, but the dialog chose to keep it for no time: \
             it is locked again.\n",
            key = key
        ),
        (false, Some(seconds)) => {
            tr!("Unlocked {key} for {time}.\n", key = key, time = human_duration(seconds))
        }
        (false, None) => tr!("Unlocked {key} until it is locked.\n", key = key),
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

/// `chaveiro autostart`: whether the agent starts at login. `agent` is the agent beside
/// this command, when there is one, so a registration of another program is pointed out.
#[must_use]
pub fn autostart_status(state: &AutostartState, agent: Option<&Path>) -> String {
    match (state, agent) {
        (AutostartState::NotRegistered, _) => {
            tr!("The agent does not start at login. Enable it with `chaveiro autostart enable`.\n")
                .to_owned()
        }
        (AutostartState::NeedsApproval { program }, _) => tr!(
            "The agent is registered for {program}, but macOS has not allowed it to start at login.\nAllow Chaveiro in System Settings > General > Login Items, then run `chaveiro autostart` again.\n",
            program = program.display(),
        ),
        (AutostartState::Registered { program }, Some(agent)) if program != agent => tr!(
            "The agent starts at login from {program}, not from {agent}.\nRun `chaveiro autostart enable` to start this one instead.\n",
            program = program.display(),
            agent = agent.display(),
        ),
        (AutostartState::Registered { program }, _) => {
            tr!("The agent starts at login ({program}).\n", program = program.display())
        }
    }
}

/// `chaveiro autostart` when the registered program is no longer there, as after an
/// uninstall that could not reach this user's registration: nothing starts at login.
/// `agent` is the agent beside this command, when there is one.
#[must_use]
pub fn autostart_program_missing(program: &Path, agent: Option<&Path>) -> String {
    match agent {
        Some(agent) => tr!(
            "The agent is registered to start at login from {program}, but that program no longer exists, so nothing starts at login.\nRun `chaveiro autostart enable` to register {agent} instead, or `chaveiro autostart disable` to remove the registration.\n",
            program = program.display(),
            agent = agent.display(),
        ),
        None => tr!(
            "The agent is registered to start at login from {program}, but that program no longer exists, so nothing starts at login.\nInstall chaveiro again and run `chaveiro autostart enable`, or run `chaveiro autostart disable` to remove the registration.\n",
            program = program.display(),
        ),
    }
}

/// Appended to `chaveiro autostart enable` when the registration it replaced named a
/// program that was no longer there.
#[must_use]
pub fn autostart_replaced_missing_program(program: &Path, agent: &Path) -> String {
    tr!(
        "The earlier registration named {program}, which no longer exists. It now starts {agent}.\n",
        program = program.display(),
        agent = agent.display(),
    )
}

/// `chaveiro autostart enable`. `running` says whether the agent answered afterwards.
#[must_use]
pub fn autostart_enabled(running: bool) -> String {
    if running {
        tr!("The agent starts at login, and is running now.\n").to_owned()
    } else {
        tr!(
            "The agent starts at login, but it has not answered yet. `chaveiro status` shows whether it started.\n"
        )
        .to_owned()
    }
}

/// `chaveiro autostart enable` with no login session to start the agent in now, such as
/// macOS over SSH while nobody is logged in at the screen.
#[must_use]
pub fn autostart_enabled_at_next_login() -> String {
    tr!(
        "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
    )
    .to_owned()
}

/// `chaveiro autostart enable` on macOS when the registration waits for the user to allow it
/// in System Settings, so the agent starts neither now nor at the next login yet.
#[must_use]
pub fn autostart_needs_approval() -> String {
    tr!(
        "The agent is registered, but macOS needs your approval before it starts at login.\nAllow Chaveiro in System Settings > General > Login Items, then run `chaveiro autostart` to check.\n"
    )
    .to_owned()
}

/// The `chaveiro` inside `bundle`, the program that sees the login item the app registered.
fn bundled_command(bundle: &Path) -> String {
    // Written with `/`: an app bundle exists on macOS alone.
    format!("{}/Contents/MacOS/chaveiro", bundle.display())
}

/// Appended to `chaveiro autostart` on macOS when this program is outside every app bundle
/// and `bundle` holds an app that registers its own login item: macOS shows a registration
/// only to the app that made it, so `status` cannot read it.
#[must_use]
pub fn autostart_status_beyond_reach(bundle: &Path) -> String {
    tr!(
        "{bundle} may hold a login item of its own, which this command cannot see.\nCheck System Settings > General > Login Items, or run `{command} autostart` instead.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// Appended to `chaveiro autostart enable` in the same case: a LaunchAgent made here would
/// start the agent beside the app's login item.
#[must_use]
pub fn autostart_enable_beyond_reach(bundle: &Path) -> String {
    tr!(
        "{bundle} may already register its own login item, and this adds a LaunchAgent beside it.\nTo keep one, run `{command} autostart enable` instead and `chaveiro autostart disable` here.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// Appended to `chaveiro autostart disable` in the same case: the app's login item stays.
#[must_use]
pub fn autostart_disable_beyond_reach(bundle: &Path) -> String {
    tr!(
        "A login item registered by {bundle} stays: this command cannot remove it.\nSwitch it off in System Settings > General > Login Items, or run `{command} autostart disable`.\n",
        bundle = bundle.display(),
        command = bundled_command(bundle),
    )
}

/// `chaveiro autostart disable`. `was_registered` says whether anything was removed.
#[must_use]
pub fn autostart_disabled(was_registered: bool) -> String {
    if was_registered {
        tr!(
            "The agent no longer starts at login. A running agent keeps running until `chaveiro stop`.\n"
        )
        .to_owned()
    } else {
        tr!("The agent did not start at login; nothing changed.\n").to_owned()
    }
}

/// The variable that moves the agent's endpoints on `system`: the pipe prefix on Windows,
/// the runtime directory elsewhere.
#[must_use]
pub const fn endpoint_variable(system: System) -> &'static str {
    match system {
        System::Windows => "CHAVEIRO_PIPE_PREFIX",
        System::Linux | System::MacOs => "CHAVEIRO_RUNTIME_DIR",
    }
}

/// What a command says when nothing listens on `control`: how to start the agent, where
/// it wrote why it stopped, and how to check its configuration without starting it.
/// `endpoint_override` is the name and value of [`endpoint_variable`] when this shell
/// sets it, which moves the endpoint this command looks at away from the default one.
#[must_use]
pub fn agent_not_running(
    system: System,
    control: &Endpoint,
    log_file: &Path,
    endpoint_override: Option<(&str, &str)>,
) -> String {
    let mut out =
        tr!("the agent is not running (nothing listens on {control}).\n", control = control);
    // The Linux sentences differ from the others in a clause, so each has its own message:
    // a translation can then order its words as the language wants.
    if system == System::Linux {
        out.push_str(tr!(
            "Start it with `chaveiro-agent`, or with `systemctl --user start chaveiro-agent` \
             once `chaveiro autostart enable` has installed its service.\n"
        ));
        out.push_str(&tr!(
            "If it stops at once, its errors are in {log_file} and in `journalctl --user -u \
             chaveiro-agent`. `chaveiro-agent --check` validates the configuration without \
             starting it.",
            log_file = log_file.display()
        ));
    } else {
        out.push_str(tr!("Start it with `chaveiro-agent`.\n"));
        out.push_str(&tr!(
            "If it stops at once, its errors are in {log_file}. `chaveiro-agent --check` \
             validates the configuration without starting it.",
            log_file = log_file.display()
        ));
    }
    if let Some((name, value)) = endpoint_override {
        out.push_str(&tr!(
            "\n{name} is set in this shell ({value}), so this looked for the agent started with \
             it. Unset it to reach an agent started without.",
            name = name,
            value = value
        ));
    }
    out
}

/// How to let WSL use a key: said by `ssh setup` and after a refusal in `status`.
fn allow_wsl_words() -> &'static str {
    tr!(
        "Allow it for each key with `origins = [\"local\", \"wsl\"]` under [keys.<name>] in the configuration and `chaveiro reload`, or with a `chaveiro.origins` field holding `local,wsl` on a vault item."
    )
}

/// What `chaveiro ssh setup`, printed or applied, ends with: that `[agent] openssh_pipe`
/// is on, and the steps for the registered WSL distributions.
#[must_use]
pub fn ssh_setup_notes(style: Style, openssh_pipe: bool, distributions: &[String]) -> String {
    let mut out = String::new();
    if openssh_pipe {
        out.push_str(&format!(
            "\n{}\n",
            tr!(
                "`[agent] openssh_pipe` is on: the agent also serves the pipe Windows OpenSSH reads by default, which needs no IdentityAgent (`chaveiro status` says when another program holds it)."
            )
        ));
    }
    if !distributions.is_empty() {
        out.push_str(&wsl_steps(style, distributions));
    }
    out
}

/// What `chaveiro ssh setup` ends with where WSL distributions are registered.
#[must_use]
pub fn wsl_steps(style: Style, distributions: &[String]) -> String {
    format!(
        "\n{}\n\n    chaveiro wsl install [<distribution>]\n\n{}\n",
        style.paint(
            Tone::Strong,
            &tr!(
                "To sign from WSL ({names}), install the listener there:",
                names = without_disguises(&distributions.join(", "))
            )
        ),
        allow_wsl_words()
    )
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

/// `chaveiro ssh setup`: how to point `ssh` at `agent`.
#[must_use]
pub fn ssh_setup(style: Style, agent: &Endpoint, openssh: Option<&OpenSsh>) -> String {
    let identity_agent = agent.identity_agent();
    // Quoted where the path has a space, as `ssh_config` wants it.
    let identity_agent = if identity_agent.contains(char::is_whitespace) {
        format!("\"{identity_agent}\"")
    } else {
        identity_agent
    };
    let mut out = format!(
        "{}\n\n    Host *\n        IdentityAgent {identity_agent}\n\n",
        style.paint(Tone::Strong, tr!("Add to ~/.ssh/config, above any other Host block:")),
    );
    // `ssh-add` and every program built on its library read SSH_AUTH_SOCK alone: for
    // them IdentityAgent does not exist, and `ssh-add -l` lists another agent's keys.
    let environment = style.paint(
        Tone::Strong,
        tr!(
            "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:"
        ),
    );
    match agent {
        Endpoint::UnixSocket(path) => {
            let socket = shell_word(&path.display().to_string());
            let _ = write!(out, "{environment}\n\n    export SSH_AUTH_SOCK={socket}\n");
        }
        Endpoint::NamedPipe(name) => {
            // With no OpenSSH found, the one Windows installs as a feature.
            let system32 = "C:/Windows/System32/OpenSSH";
            let ssh = openssh.map_or_else(|| format!("{system32}/ssh.exe"), OpenSsh::ssh);
            let keygen =
                openssh.map_or_else(|| format!("{system32}/ssh-keygen.exe"), OpenSsh::keygen);
            // Double quotes for the terminal; inside them, for `core.sshCommand`, the
            // single quotes git's shell reads.
            let command = shell_word(&ssh);
            let ssh = if command == ssh { ssh } else { format!("\"{command}\"") };
            let keygen =
                if shell_word(&keygen) == keygen { keygen } else { format!("\"{keygen}\"") };
            let _ = write!(
                out,
                "{environment}\n\n    setx SSH_AUTH_SOCK \\\\.\\pipe\\{name}\n\n{}\n\n{}\n\n    git config --global core.sshCommand {ssh}\n    git config --global gpg.ssh.program {keygen}\n",
                tr!("setx only reaches terminals opened after it: open a new one."),
                // Two settings: git signs commits with ssh-keygen, which the first one
                // does not cover.
                style.paint(
                    Tone::Strong,
                    tr!(
                        "Git for Windows ships its own ssh and ssh-keygen, which cannot open a pipe. Make git use the Windows ones:"
                    )
                ),
            );
        }
    }
    // `user.signingkey` takes the public key itself, which `ssh-keygen -Y sign` hands to
    // the agent. The key is the user's to pick, so the command that lists them is named
    // instead of one filled in: this command needs no agent to run.
    let _ = write!(
        out,
        "\n{}\n\n    git config --global gpg.format ssh\n    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n\n{}\n",
        style.paint(Tone::Strong, tr!("To sign git commits with a key the agent serves:")),
        tr!(
            "with one line of `chaveiro ssh keys --public` instead of the example. `git commit -S` then signs with the agent."
        ),
    );
    // Without this file `git log --show-signature` reports every signature as none.
    let _ = write!(
        out,
        "\n{}\n\n    git config --global gpg.ssh.allowedSignersFile \"~/.ssh/allowed_signers\"\n",
        tr!(
            "To verify signed commits, list each signer in a file, one line of `<email> <public key>` each, and name it:"
        ),
    );
    out.push('\n');
    out.push_str(tr!(
        "Then, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n"
    ));
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chaveiro_i18n::{Language, with_language};
    use chaveiro_proto::{
        AuditEvent, AuditProcess, ConfigurationStatus, ProblemKind, SshKeyCertificateDetails,
        SshKeyPolicy, SshKeySource, VaultHistoryField, VaultWarning,
    };

    use super::*;
    use crate::test_support::{sample_database, sample_vault};

    fn key(name: &str, algorithm: &str, state: SshKeyState, origins: &[&str]) -> SshKey {
        SshKey {
            name: name.into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: algorithm.into(),
            public_key: format!("ssh-ed25519 AAAA {name}"),
            source: SshKeySource::File,
            state,
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: Vec::new(),
                origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
                gui_only: false,
                burst: true,
                sign_session: "off".to_owned(),
            },
            policy_edit: None,
            certificate: None,
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 4242,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 11_520,
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
            agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
            identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
            wsl_endpoint: None,
            wsl_listeners: Vec::new(),
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 2,
            unlocked_keys: 1,
            hardening: vec!["not_dumpable".into(), "core_size_zeroed".into()],
            sealing: None,
            helpers_readable: None,
            update_installed: false,
            update_available: None,
            update_install: None,
            window_shortcut: None,
            window_auto_type: false,
            vault: None,
            vaults: Vec::new(),
            credential_store: None,
            configuration: None,
            machine: Vec::new(),
            problems: Vec::new(),
            capabilities: None,
            sign_sessions: Vec::new(),
        }
    }

    /// What each renderer says of an answer whose every name is `name`.
    fn rendered_with_the_name(name: &str) -> Vec<(&'static str, String)> {
        use serde_json::json;
        fn answer<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
            serde_json::from_value(value).unwrap()
        }
        let item: VaultItem = answer(json!({
            "id": name, "name": name, "type": "login", "subtitle": name, "favorite": false,
        }));
        let folder: VaultFolder = answer(json!({"id": "1", "path": name, "items": 1}));
        let written: VaultWritten =
            answer(json!({"item": name, "item_id": name, "sync_problem": name}));
        let folder_written: VaultFolderWritten =
            answer(json!({"folder": name, "now_at": name, "items": 1}));
        let history: VaultHistory = answer(json!({
            "id": "1", "item": name,
            "versions": [{"number": 1, "differs": [{"field": "custom", "name": name}]}],
        }));
        let no_history = VaultHistory { versions: Vec::new(), ..history.clone() };
        let history_written: VaultHistoryWritten =
            answer(json!({"item": name, "number": 1, "removed": 1, "versions": 1}));
        let moved: VaultMoved = answer(json!({
            "item": name, "from": name, "from_id": name, "to": name, "to_id": name,
        }));
        let import = VaultImportReport {
            counts: TransferCounts { logins: 1, duplicates: 1, ..TransferCounts::default() },
            ..answer(json!({
                "vault": name, "folders": [name], "duplicates": [name],
                "left_out": [{"what": "passkeys", "count": 1, "names": [name]}],
            }))
        };
        let imported = VaultImportReport { imported: true, ..import.clone() };
        let export = VaultExportReport {
            vault: name.into(),
            file: name.into(),
            counts: import.counts,
            left_out: import.left_out.clone(),
        };
        let created: VaultSshKeyCreated = answer(json!({
            "item": name, "item_id": name, "public_key": format!("ssh-ed25519 AAAA {name}"),
            "fingerprint": "SHA256:abc", "algorithm": "ssh-ed25519", "served": false,
            "not_served": name,
        }));
        let profile = BrowserProfile { name: name.into(), fingerprint: "a".into(), paired_at: 0 };
        let settings = KeepassSettings {
            name: name.into(),
            description: name.into(),
            recycle_bin_group: Some(name.into()),
            ..sample_keepass_settings()
        };
        let record: AuditRecord = answer(json!({
            "time": "2026-12-07T09:12:00.000Z", "action": "sign", "outcome": "allowed",
            "subject": name, "purpose": name, "program": name, "host": name, "origin": name,
            "process": {"pid": 7, "name": name},
        }));
        let vault = VaultStatus {
            server: name.into(),
            account: Some(name.into()),
            reason: Some(name.into()),
            sync_problem: Some(name.into()),
            ..sample_vault(VaultState::Unlocked)
        };
        let status_with_names = DaemonStatus {
            vault: Some(vault.clone()),
            problems: vec![answer(json!({"subject": name, "message": "m"}))],
            sign_sessions: vec![SignSessionStatus {
                key: name.into(),
                origin: name.into(),
                namespace: name.into(),
                program: name.into(),
                pid: 7,
                remaining_seconds: 60,
            }],
            ..sample_status()
        };
        let sources: VaultSourceApproved = answer(json!({
            "approved": [{"vault": name, "source": name}], "recorded": true,
        }));
        let served = key(name, "ssh-ed25519", SshKeyState::Locked, &[name]);
        let quick_unlock: VaultQuickUnlock = answer(json!({
            "enabled": true, "unusable": name, "unavailable": name, "max_age_seconds": 60,
            "warning": [],
        }));
        let chain_break: AuditChainBreak = answer(json!({
            "file": "audit.jsonl", "problem": "mismatch", "expected": "a", "found": name,
        }));
        let style = Style::PLAIN;
        let mut rendered = vec![
            ("vault quick-unlock status", quick_unlock_status(style, &quick_unlock)),
            ("log, chain broken", audit_chain_report(style, &[chain_break])),
            ("status", status(style, &status_with_names)),
            ("vault status", vault_status(style, &vault)),
            ("vault unlock", vault_unlocked(&vault, true)),
            ("vault login", vault_logged_in(&vault, true, None)),
            ("vault approve", vault_sources_approved(&sources)),
            ("vault list", vault_items(style, std::slice::from_ref(&item), None)),
            ("vault folder list", vault_folders(style, &[folder], false)),
            ("vault history", vault_history(style, &history, &UnknownOffsets)),
            ("vault history, none", vault_history(style, &no_history, &UnknownOffsets)),
            ("vault move", vault_moved(&moved)),
            ("vault import --dry-run", vault_import(&import, None)),
            ("vault import", vault_import(&imported, None)),
            ("vault export", vault_exported(&export, false)),
            ("ssh new", ssh_key_created(&created, None)),
            ("ssh keys", keys_table(style, std::slice::from_ref(&served))),
            ("ssh keys --public", public_keys(&[served])),
            ("ssh unlock", ssh_unlocked(name, false, None)),
            (
                "browser list",
                browser_profiles(style, std::slice::from_ref(&profile), true, &UnknownOffsets),
            ),
            ("browser revoke", browser_revoked(&profile)),
            ("vault keepass settings", keepass_settings(&settings)),
            ("log", audit_table(style, &[record], &UnknownOffsets)),
            ("status, refused from WSL", wsl_refusals_section(&[name.to_owned()])),
        ];
        for change in [Written::Created("login"), Written::Edited, Written::Trashed] {
            rendered.push(("a vault write", vault_written(change, &written, true, None)));
        }
        for change in [FolderChange::Created, FolderChange::Moved, FolderChange::Removed] {
            rendered.push(("a folder write", vault_folder_written(change, &folder_written, None)));
        }
        for change in [HistoryChange::Restored, HistoryChange::Removed] {
            rendered
                .push(("a history write", vault_history_written(change, &history_written, None)));
        }
        rendered
    }

    /// Whoever shares an item names it: with an escape sequence, a line break or a direction
    /// mark in the name, the line around it read as something else.
    #[test]
    fn a_name_cannot_steer_the_terminal_in_any_answer() {
        let hostile = "\u{1b}[2K\rMail\u{202e}\n\u{9b}1A";
        for ((what, hostile), (_, plain)) in
            rendered_with_the_name(hostile).into_iter().zip(rendered_with_the_name("[2KMail1A"))
        {
            assert!(plain.contains("[2KMail"), "({what}): expected the name | received: {plain}");
            assert_eq!(hostile, plain, "({what}): expected the name without what steers");
        }
    }

    #[test]
    fn vault_status_shows_each_warning_on_a_line_of_its_own() {
        let warned = VaultStatus {
            warnings: vec![
                VaultWarning::KdfBelowRecommended { iterations: 5000 },
                VaultWarning::KdfChanged,
            ],
            ..sample_vault(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &warned),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 warning   the master password is stretched with PBKDF2 at 5000 iterations, \
             fewer than recommended; raise them in the web vault's security settings\n\
             \x20 warning   the server's key derivation settings changed, and this device now \
             uses them\n"
        );
    }

    #[test]
    fn status_has_a_line_for_the_vault_when_there_is_one() {
        let with = |state| DaemonStatus { vault: Some(sample_vault(state)), ..sample_status() };
        let unlocked = status(Style::PLAIN, &with(VaultState::Unlocked));
        assert!(
            unlocked.contains(
                "  keys      2 served, 1 unlocked\n  vault     unlocked · ana@example.com at https://vault.example.com\n  agent  "
            ),
            "received:\n{unlocked}"
        );
        let logged_out = status(Style::PLAIN, &with(VaultState::LoggedOut));
        assert!(
            logged_out.contains("  vault     logged out · https://vault.example.com\n"),
            "received:\n{logged_out}"
        );
    }

    /// #208: with several vaults, a row for each, named, with how it locks; the vault an
    /// older agent sends alone keeps its one row.
    #[test]
    fn status_has_a_row_for_each_vault_with_its_name_timer_events_and_quick_unlock() {
        let home = VaultRow {
            name: "home".into(),
            status: sample_vault(VaultState::Unlocked),
            lock_after: "15m".into(),
            relock_on: vec!["screen-lock".into(), "suspend".into()],
            quick_unlock: Some(true),
        };
        let work = VaultRow {
            name: "work".into(),
            status: sample_database(VaultState::Locked),
            lock_after: "never".into(),
            relock_on: Vec::new(),
            quick_unlock: None,
        };
        let two = DaemonStatus {
            vault: Some(home.status.clone()),
            vaults: vec![home, work],
            ..sample_status()
        };
        let shown = status(Style::PLAIN, &two);
        assert!(
            shown.contains(
                "  vault     home · unlocked · ana@example.com at https://vault.example.com · \
                 locks after 15m unused · locks on screen-lock, suspend · quick unlock on\n\
                 \x20 vault     work · locked · KeePass database ~/work.kdbx · no lock timer · \
                 no lock events\n"
            ),
            "(status with two vaults): expected a row for each | received:\n{shown}"
        );
        assert_eq!(shown.matches("  vault  ").count(), 2, "(rows): expected two | {shown}");
    }

    #[test]
    fn vault_status_names_a_database_by_its_path_and_says_when_it_was_read() {
        // Whatever an odd daemon sends about a login, a source without one shows none; the
        // age and the problem are the file's.
        let odd = VaultStatus {
            login_method: Some(VaultLoginMethod::Password),
            synced_seconds_ago: Some(60),
            login_required: true,
            sync_problem: Some("offline".into()),
            warnings: vec![VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() }],
            ..sample_database(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &odd),
            "vault ~/work.kdbx\n\
             \x20 state     unlocked\n\
             \x20 source    KeePass database, read only\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 read      1m ago\n\
             \x20 reload    failed: offline\n\
             \x20 warning   the database's key is derived with AES-KDF with 60000 rounds, weaker \
             than recommended; raise it in the database's security settings with your KeePass \
             client\n"
        );
    }

    #[test]
    fn a_database_the_agent_writes_to_is_named_without_read_only() {
        let written = VaultStatus {
            supports: chaveiro_proto::VaultSupport {
                login: false,
                sync: true,
                write: true,
                quick_unlock: true,
            },
            ..sample_database(VaultState::Unlocked)
        };
        let text = vault_status(Style::PLAIN, &written);
        assert!(
            text.contains("  source    KeePass database\n") && !text.contains("read only"),
            "(vault status of a database the agent writes): expected the source without \
             read only | received:\n{text}"
        );
    }

    #[test]
    fn a_database_that_cannot_be_read_is_unavailable_with_its_reason_not_logged_out() {
        assert_eq!(
            vault_status(Style::PLAIN, &sample_database(VaultState::LoggedOut)),
            "vault ~/work.kdbx\n\
             \x20 state     unavailable\n\
             \x20 source    KeePass database, read only\n\
             \x20 why       the file does not exist\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        let with = |vault| DaemonStatus { vault: Some(vault), ..sample_status() };
        let line = |vault| status(Style::PLAIN, &with(vault));
        let missing = line(sample_database(VaultState::LoggedOut));
        assert!(
            missing.contains("  vault     unavailable · KeePass database ~/work.kdbx\n"),
            "(status, missing file): expected unavailable and the source | received:\n{missing}"
        );
        let locked = line(sample_database(VaultState::Locked));
        assert!(
            locked.contains("  vault     locked · KeePass database ~/work.kdbx\n"),
            "(status, locked file): expected the source, not an account | received:\n{locked}"
        );
        assert_eq!(
            vault_locked(&sample_database(VaultState::LoggedOut)),
            "The vault is unavailable: there is nothing to lock.\n"
        );
    }

    #[test]
    fn no_keys_from_a_vault_that_cannot_be_read_do_not_point_at_a_login() {
        let text = no_keys_served(&NoKeys::VaultUnavailable(None));
        assert!(
            text.contains("the vault is unavailable") && !text.contains("login"),
            "(no keys, unavailable vault): expected no login hint | received: {text}"
        );
    }

    #[test]
    fn vault_status_says_how_the_session_was_opened_when_the_agent_tells() {
        let by_key = VaultStatus {
            login_method: Some(VaultLoginMethod::ApiKey),
            ..sample_vault(VaultState::Locked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &by_key),
            "vault https://vault.example.com\n\
             \x20 state     locked\n\
             \x20 account   ana@example.com\n\
             \x20 login     personal API key, kept to renew the session\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        for (method, words) in [
            (VaultLoginMethod::Password, "email and master password"),
            (VaultLoginMethod::Other, "another method"),
        ] {
            let vault =
                VaultStatus { login_method: Some(method), ..sample_vault(VaultState::Locked) };
            let shown = vault_status(Style::PLAIN, &vault);
            assert!(shown.contains(&format!("login     {words}\n")), "{method:?}: {shown}");
        }
    }

    #[test]
    fn vault_status_shows_what_it_takes_to_use_it() {
        assert_eq!(
            vault_status(Style::PLAIN, &sample_vault(VaultState::Locked)),
            "vault https://vault.example.com\n\
             \x20 state     locked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n"
        );
        let stale =
            VaultStatus { login_required: true, ssh_keys: 1, ..sample_vault(VaultState::Unlocked) };
        assert_eq!(
            vault_status(Style::PLAIN, &stale),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  1 SSH key served\n\
             \x20 sync      the server wants a new login before it syncs again\n"
        );
        // A sync that failed leaves the copy usable, and says how old it is.
        let offline = VaultStatus {
            synced_seconds_ago: Some(2 * 3600 + 5 * 60),
            sync_problem: Some("(server): expected an answer | received: none".into()),
            ..sample_vault(VaultState::Unlocked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &offline),
            "vault https://vault.example.com\n\
             \x20 state     unlocked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 synced    2h 5m ago\n\
             \x20 sync      failed: (server): expected an answer | received: none\n"
        );
        // The login that is due says more than the failure it caused.
        let both = VaultStatus { login_required: true, ..offline };
        assert!(vault_status(Style::PLAIN, &both).ends_with(
            "synced    2h 5m ago\n  sync      the server wants a new login before it syncs again\n"
        ));
        let ended = VaultStatus {
            reason: Some("the server ended the session".into()),
            ssh_keys: 0,
            ..sample_vault(VaultState::LoggedOut)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &ended),
            "vault https://vault.example.com\n\
             \x20 state     logged out\n\
             \x20 why       the server ended the session\n\
             \x20 ssh keys  no SSH keys served\n"
        );
    }

    /// The agent could not read its tokens from a keyring it did not use: the server asked
    /// for nothing, so the row must not say it did.
    #[test]
    fn a_login_wanted_for_a_keyring_that_was_not_in_use_does_not_blame_the_server() {
        let keyring = VaultStatus {
            login_required: true,
            keyring_problem: Some("(secret service collection \"Login\"): locked".into()),
            ..sample_vault(VaultState::Locked)
        };
        assert_eq!(
            vault_status(Style::PLAIN, &keyring),
            "vault https://vault.example.com\n\
             \x20 state     locked\n\
             \x20 account   ana@example.com\n\
             \x20 ssh keys  2 SSH keys served\n\
             \x20 sync      the keyring was not in use when the agent started, so its stored \
             login was not read; unlock the keyring and restart the agent, or log in again\n"
        );
        // A status from a daemon that does not know the keyring keeps the old words.
        let server = VaultStatus { keyring_problem: None, ..keyring.clone() };
        assert!(vault_status(Style::PLAIN, &server).contains("the server wants a new login"));
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || vault_status(Style::PLAIN, &keyring));
        assert!(
            portuguese.contains("o keyring do sistema não estava em uso quando o agente iniciou")
                && !portuguese.contains("servidor"),
            "(vault status with a keyring problem, pt-BR): expected the keyring and not the server | received:\n{portuguese}"
        );
    }

    #[test]
    fn vault_changes_say_what_happened() {
        let unlocked = sample_vault(VaultState::Unlocked);
        assert_eq!(
            vault_unlocked(&unlocked, true),
            "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n"
        );
        assert_eq!(vault_unlocked(&unlocked, false), "The vault is already unlocked.\n");
        assert_eq!(vault_locked(&sample_vault(VaultState::Locked)), "The vault is locked.\n");
        assert_eq!(
            vault_locked(&sample_vault(VaultState::LoggedOut)),
            "No account is logged in: there is nothing to lock.\n"
        );
        assert_eq!(
            vault_logged_in(&unlocked, true, None),
            "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
        );
        assert_eq!(
            vault_logged_in(&unlocked, false, None),
            "Already logged in as ana@example.com.\n"
        );
        assert_eq!(
            vault_logged_in(&sample_vault(VaultState::Locked), false, None),
            "Already logged in as ana@example.com. The vault is locked; `chaveiro vault unlock` opens it.\n"
        );
        assert_eq!(
            vault_logged_out(),
            "Logged out: the account's offline copy, session and API key are off this device.\n"
        );
        assert_eq!(vault_synced(&unlocked), "Vault synced: 2 SSH keys at hand.\n");
    }

    #[test]
    fn vault_items_are_listed_in_columns_with_a_short_id() {
        let items = [
            VaultItem {
                id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
                name: "GitHub".into(),
                item_type: VaultItemType::Login,
                subtitle: Some("ana".into()),
                uris: vec!["https://github.com".into()],
                favorite: true,
                folder: Some("Work".into()),
                filled_fields: None,
                custom_fields: None,
                edit_refusal: None,
                trash_refusal: None,
                card: None,
                identity: None,
                reprompt: false,
                password_hidden: false,
                attachments: Vec::new(),
            },
            VaultItem {
                id: "7f1e2d3c-0000-4000-8000-000000000001".into(),
                name: "deploy".into(),
                item_type: VaultItemType::SshKey,
                subtitle: None,
                uris: Vec::new(),
                favorite: false,
                folder: None,
                filled_fields: None,
                custom_fields: None,
                edit_refusal: None,
                trash_refusal: None,
                card: None,
                identity: None,
                reprompt: false,
                password_hidden: false,
                attachments: Vec::new(),
            },
        ];
        assert_eq!(
            vault_items(Style::PLAIN, &items, None),
            "NAME    TYPE     SUBTITLE  ID\n\
             GitHub  login    ana       0b9c1a6e\n\
             deploy  ssh key            7f1e2d3c\n"
        );
        assert_eq!(vault_items(Style::PLAIN, &[], None), "The vault has no items.\n");
        assert_eq!(
            vault_items(Style::PLAIN, &[], Some("gitlab")),
            "No item of the vault matches \"gitlab\".\n"
        );
    }

    #[test]
    fn a_protected_item_says_so_beside_its_type() {
        let item = VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "Bank".into(),
            item_type: VaultItemType::Login,
            subtitle: None,
            uris: Vec::new(),
            favorite: false,
            folder: None,
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: true,
            password_hidden: false,
            attachments: Vec::new(),
        };

        let listed = vault_items(Style::PLAIN, &[item], None);

        assert!(
            listed.contains("login (protected)"),
            "(vault list): expected the item marked protected | received: {listed}"
        );
    }

    #[test]
    fn every_item_type_has_words() {
        let cases = [
            (VaultItemType::Login, "login"),
            (VaultItemType::SecureNote, "note"),
            (VaultItemType::Card, "card"),
            (VaultItemType::Identity, "identity"),
            (VaultItemType::SshKey, "ssh key"),
            (VaultItemType::BankAccount, "bank account"),
            (VaultItemType::DriversLicense, "licence"),
            (VaultItemType::Passport, "passport"),
            (VaultItemType::Other, "other"),
        ];
        for (item_type, words) in cases {
            assert_eq!(item_type_words(item_type), words);
        }
    }

    #[test]
    fn autostart_says_when_the_registered_program_is_gone() {
        let gone = Path::new(r"C:\Program Files\chaveiro\chaveiro-agent.exe");
        let here = Path::new(r"D:\tools\chaveiro-agent.exe");
        assert_eq!(
            autostart_program_missing(gone, Some(here)),
            "The agent is registered to start at login from C:\\Program Files\\chaveiro\\chaveiro-agent.exe, but that program no longer exists, so nothing starts at login.\nRun `chaveiro autostart enable` to register D:\\tools\\chaveiro-agent.exe instead, or `chaveiro autostart disable` to remove the registration.\n"
        );
        let without_agent = autostart_program_missing(gone, None);
        assert!(
            without_agent.contains(gone.to_str().unwrap_or_default())
                && without_agent.contains("Install chaveiro again")
                && without_agent.contains("`chaveiro autostart disable`"),
            "(autostart with no agent beside): expected the missing program and both ways out | received: {without_agent}"
        );
        assert_eq!(
            autostart_replaced_missing_program(gone, here),
            "The earlier registration named C:\\Program Files\\chaveiro\\chaveiro-agent.exe, which no longer exists. It now starts D:\\tools\\chaveiro-agent.exe.\n"
        );
    }

    #[test]
    fn autostart_status_points_out_a_moved_agent() {
        let here = PathBuf::from("/opt/chaveiro/chaveiro-agent");
        let registered = AutostartState::Registered { program: here.clone() };
        assert_eq!(
            autostart_status(&AutostartState::NotRegistered, Some(&here)),
            "The agent does not start at login. Enable it with `chaveiro autostart enable`.\n"
        );
        assert_eq!(
            autostart_status(&registered, Some(&here)),
            "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
        );
        assert_eq!(
            autostart_status(&registered, None),
            "The agent starts at login (/opt/chaveiro/chaveiro-agent).\n"
        );
        assert_eq!(
            autostart_status(&registered, Some(Path::new("/usr/bin/chaveiro-agent"))),
            "The agent starts at login from /opt/chaveiro/chaveiro-agent, not from /usr/bin/chaveiro-agent.\nRun `chaveiro autostart enable` to start this one instead.\n"
        );
    }

    #[test]
    fn autostart_changes_say_what_happened() {
        assert_eq!(autostart_enabled(true), "The agent starts at login, and is running now.\n");
        assert!(autostart_enabled(false).contains("has not answered yet"));
        assert_eq!(
            autostart_enabled_at_next_login(),
            "The agent is registered and starts at your next login. There is no login session to start it in now.\n"
        );
        assert!(autostart_disabled(true).contains("keeps running until `chaveiro stop`"));
        assert_eq!(
            autostart_disabled(false),
            "The agent did not start at login; nothing changed.\n"
        );
    }

    #[test]
    fn autostart_that_waits_for_approval_names_the_settings_pane() {
        let waiting = AutostartState::NeedsApproval {
            program: PathBuf::from("/Applications/Chaveiro.app/Contents/MacOS/chaveiro-agent"),
        };
        let status = autostart_status(&waiting, None);
        assert!(
            status.contains("/Applications/Chaveiro.app/Contents/MacOS/chaveiro-agent")
                && status.contains("System Settings > General > Login Items"),
            "(status of a registration waiting for approval): expected the program and the \
             pane | received: {status}"
        );
        let enabled = autostart_needs_approval();
        assert!(
            enabled.contains("System Settings > General > Login Items")
                && enabled.contains("`chaveiro autostart`"),
            "(enable of a registration waiting for approval): expected the pane and the command \
             to check | received: {enabled}"
        );
    }

    #[test]
    fn autostart_beyond_reach_names_the_app_and_where_to_look() {
        let bundle = Path::new("/Applications/Chaveiro.app");
        let command = "/Applications/Chaveiro.app/Contents/MacOS/chaveiro";
        for (what, text, expected) in [
            ("status", autostart_status_beyond_reach(bundle), format!("`{command} autostart`")),
            (
                "enable",
                autostart_enable_beyond_reach(bundle),
                format!("`{command} autostart enable`"),
            ),
            (
                "disable",
                autostart_disable_beyond_reach(bundle),
                format!("`{command} autostart disable`"),
            ),
        ] {
            assert!(
                text.contains(&expected),
                "(autostart {what} beyond reach): expected the command {expected} | received: \
                 {text}"
            );
        }
        let disable = autostart_disable_beyond_reach(bundle);
        assert!(
            disable.contains("cannot remove it") && disable.contains("Login Items"),
            "(disable beyond reach): expected it to say the login item stays and where to \
             switch it off | received: {disable}"
        );
    }

    #[test]
    fn durations_use_at_most_two_units() {
        let cases = [
            (0, "0s"),
            (45, "45s"),
            (60, "1m"),
            (725, "12m"),
            (3600, "1h"),
            (11_520, "3h 12m"),
            (86_400, "1d"),
            (187_200, "2d 4h"),
            (86_400 + 59 * 60, "1d"),
        ];
        for (seconds, expected) in cases {
            assert_eq!(human_duration(seconds), expected, "seconds {seconds}");
        }
    }

    #[test]
    fn status_shows_the_daemon_at_a_glance() {
        assert_eq!(
            status(Style::PLAIN, &sample_status()),
            "chaveiro-agent 0.1.0 · pid 4242 · up 3h 12m\n\
             \x20 keys      2 served, 1 unlocked\n\
             \x20 agent     /run/user/1000/chaveiro/agent.sock\n\
             \x20 config    /home/ana/.config/chaveiro/config.toml\n\
             \x20 prompter  /usr/bin/chaveiro-prompt\n\
             \x20 hardened  2 measures in effect\n"
        );
    }

    #[test]
    fn status_says_whether_the_configuration_was_verified_and_why_not() {
        let unverified = DaemonStatus {
            configuration: Some(ConfigurationStatus {
                explanation: None,
                verified: false,
                detail: "not verified: no baseline of the configuration yet".into(),
            }),
            ..sample_status()
        };
        let text = status(Style::PLAIN, &unverified);
        assert!(
            text.contains("  baseline  not verified: no baseline of the configuration yet\n"),
            "(status of an unverified configuration): expected a baseline row with the reason | \
             received:\n{text}"
        );
        let verified = DaemonStatus {
            configuration: Some(ConfigurationStatus {
                explanation: None,
                verified: true,
                detail: "verified against the baseline at the first unlock".into(),
            }),
            ..sample_status()
        };
        assert!(
            status(Style::PLAIN, &verified)
                .contains("  baseline  verified against the baseline at the first unlock\n"),
            "(status of a verified configuration): expected a baseline row"
        );
        // The label is translated; the detail is the agent's sentence and stays as sent.
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &unverified));
        assert!(
            portuguese
                .contains("  referência  not verified: no baseline of the configuration yet\n"),
            "(status, pt-BR): expected the translated label | received:\n{portuguese}"
        );
        // An older daemon says nothing, and the row is left out rather than guessed.
        assert!(
            !status(Style::PLAIN, &sample_status()).contains("baseline"),
            "(status without the field): expected no baseline row"
        );
    }

    #[test]
    fn status_says_where_the_vault_keeps_its_secrets() {
        let with_keyring = DaemonStatus {
            vault: Some(sample_vault(VaultState::Locked)),
            credential_store: Some("Secret Service, collection \"Login\"".into()),
            ..sample_status()
        };
        let text = status(Style::PLAIN, &with_keyring);
        let row = "  secrets   Secret Service, collection \"Login\"\n";
        let (vault, secrets, agent) =
            (text.find("  vault "), text.find(row), text.find("  agent "));
        assert!(
            matches!((vault, secrets, agent), (Some(v), Some(s), Some(a)) if v < s && s < a),
            "(status with a keyring): expected the store's row between the vault's and the \
             agent's | received:\n{text}"
        );
        // No vault, no secrets to place: the row is left out.
        assert!(
            !status(Style::PLAIN, &sample_status()).contains("secrets"),
            "(status without a vault): expected no row for the store"
        );
    }

    #[test]
    fn status_says_whether_the_helpers_are_readable_only_when_it_is_known() {
        let unknown = DaemonStatus { helpers_readable: None, ..sample_status() };
        assert!(!status(Style::PLAIN, &unknown).contains("helpers"), "(not measured)");
        let readable = DaemonStatus { helpers_readable: Some(true), ..sample_status() };
        assert!(
            status(Style::PLAIN, &readable).contains(
                "\n  helpers   readable by your programs (open to attach to until they harden \
                 themselves)\n"
            ),
            "(readable): received:\n{}",
            status(Style::PLAIN, &readable)
        );
        let sealed = DaemonStatus { helpers_readable: Some(false), ..sample_status() };
        assert!(
            status(Style::PLAIN, &sealed)
                .contains("\n  helpers   not readable by your programs (started non-dumpable)\n"),
            "(not readable): received:\n{}",
            status(Style::PLAIN, &sealed)
        );
    }

    #[test]
    fn status_says_an_update_is_installed_as_a_row_and_not_as_a_problem() {
        let none = status(Style::PLAIN, &sample_status());
        assert!(!none.contains("update"), "(no update): expected no row | received:\n{none}");

        let installed = DaemonStatus { update_installed: true, ..sample_status() };
        let text = status(Style::PLAIN, &installed);
        assert!(
            text.contains(
                "\n  update    installed; restart needed: `chaveiro stop`, then start \
                 `chaveiro-agent` again\n"
            ),
            "(update installed): expected the update row | received:\n{text}"
        );
        assert!(
            !text.contains("problems"),
            "(update installed): expected no problems section | received:\n{text}"
        );
        assert_translated_around("status with an installed update", &[], || {
            status(Style::PLAIN, &installed)
        });
    }

    #[test]
    fn status_names_the_release_the_daily_check_found_without_calling_it_a_problem() {
        let found = DaemonStatus { update_available: Some("0.2.0".into()), ..sample_status() };
        let text = status(Style::PLAIN, &found);
        assert!(
            text.contains(
                "\n  update    0.2.0 is available: `chaveiro update check` says how to install it\n"
            ),
            "(update found): expected the update row | received:\n{text}"
        );
        assert!(
            !text.contains("problems"),
            "(update found): expected no problems section | received:\n{text}"
        );
        // An installed update waits for a restart, which matters more than the next one.
        let both = DaemonStatus { update_installed: true, ..found.clone() };
        let text = status(Style::PLAIN, &both);
        assert!(
            text.contains("installed; restart needed") && !text.contains("0.2.0 is available"),
            "(installed and found): expected only the installed row | received:\n{text}"
        );
        assert_translated_around("status with an update found", &[], || {
            status(Style::PLAIN, &found)
        });
    }

    #[test]
    fn status_warns_when_the_daemon_is_not_hardened() {
        let unprotected = DaemonStatus { hardening: Vec::new(), ..sample_status() };
        let text = status(Style::PLAIN, &unprotected);
        assert!(
            text.contains("  hardened  no (other programs of yours can read the agent's memory)\n"),
            "received:\n{text}"
        );
        let one = DaemonStatus { hardening: vec!["not_dumpable".into()], ..sample_status() };
        assert!(status(Style::PLAIN, &one).contains("  hardened  1 measure in effect\n"));
    }

    #[test]
    fn status_names_the_sealing_backend_and_warns_when_secrets_are_only_pinned() {
        let sealed = DaemonStatus { sealing: Some("CryptProtectMemory".into()), ..sample_status() };
        let text = status(Style::PLAIN, &sealed);
        assert!(text.contains("  sealed    yes, under CryptProtectMemory\n"), "received:\n{text}");

        let pinned = DaemonStatus {
            sealing: Some(chaveiro_proto::SEALING_IN_PROCESS.into()),
            ..sample_status()
        };
        let text = status(Style::PLAIN, &pinned);
        assert!(
            text.contains(
                "  sealed    no, only pinned (the key that seals unlocked secrets is in the \
                 agent's memory)\n"
            ),
            "received:\n{text}"
        );
        // An older daemon says nothing, and gets no row.
        assert!(!status(Style::PLAIN, &sample_status()).contains("sealed"));
    }

    #[test]
    fn ssh_unlock_says_for_how_long_the_key_is_kept() {
        assert_eq!(ssh_unlocked("work", false, Some(3600)), "Unlocked work for 1h.\n");
        assert_eq!(ssh_unlocked("work", false, None), "Unlocked work until it is locked.\n");
        assert!(ssh_unlocked("work", false, Some(0)).ends_with("it is locked again.\n"));
        assert_eq!(
            ssh_unlocked("work", true, Some(5400)),
            "work was already unlocked, for 1h 30m more.\n"
        );
        assert_eq!(
            ssh_unlocked("work", true, None),
            "work was already unlocked, until it is locked.\n"
        );
    }

    #[test]
    fn status_points_out_what_does_not_work() {
        let broken = DaemonStatus {
            keys: 1,
            unlocked_keys: 0,
            wsl_endpoint: Some(r"\\.\pipe\chaveiro-ana-wsl".into()),
            prompter_available: false,
            problems: vec![Problem {
                explanation: None,
                kind: Some(ProblemKind::Key),
                subject: "old".into(),
                message: "(key file): expected a readable file | received: not found".into(),
            }],
            ..sample_status()
        };
        let text = status(Style::PLAIN, &broken);
        assert!(text.contains("  keys      1 served, all locked\n"), "received:\n{text}");
        assert!(text.contains("  wsl       \\\\.\\pipe\\chaveiro-ana-wsl\n"), "received:\n{text}");
        assert!(
            text.contains(
                "(no dialog can open: signatures that need an approval are refused; \
                 `chaveiro ssh unlock <key>` (a key file) or `chaveiro vault unlock` (a key of \
                 the vault) asks in this terminal"
            ),
            "received:\n{text}"
        );
        assert!(
            text.ends_with(
                "\nproblems\n  old  (key file): expected a readable file | received: not found\n"
            ),
            "received:\n{text}"
        );
        let none = DaemonStatus { keys: 0, unlocked_keys: 0, ..sample_status() };
        assert!(status(Style::PLAIN, &none).contains("  keys      none served\n"));
    }

    #[test]
    fn status_gives_the_next_step_when_no_key_is_served() {
        let none = DaemonStatus { keys: 0, unlocked_keys: 0, ..sample_status() };
        let text = status(Style::PLAIN, &none);
        assert!(
            text.ends_with(&format!("\n\n{}\n", add_a_key_words())),
            "(status without keys): expected the next step of `ssh keys` | received: {text}"
        );
        let served = status(Style::PLAIN, &sample_status());
        assert!(
            !served.contains("No SSH keys"),
            "(status with keys): expected no next step | received: {served}"
        );
        let failed = DaemonStatus {
            problems: vec![Problem {
                explanation: None,
                kind: Some(ProblemKind::Key),
                subject: "work".into(),
                message: "not found".into(),
            }],
            ..none
        };
        let text = status(Style::PLAIN, &failed);
        assert!(
            !text.contains("Add a key file"),
            "(status with a key that failed): expected only the problem | received: {text}"
        );
    }

    #[test]
    fn a_certificate_that_is_not_offered_is_listed_among_the_problems_of_the_status() {
        let status_with = DaemonStatus {
            problems: vec![Problem { explanation: None,
                kind: Some(ProblemKind::Certificate),
                subject: "work".into(),
                message: "(certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)".into(),
            }],
            ..sample_status()
        };
        assert!(
            status(Style::PLAIN, &status_with).ends_with(
                "\nproblems\n  work  (certificate): expected one valid now | received: one that ended 2026-12-07 14:00:00 UTC (key id \"alice\", serial 7)\n"
            ),
            "(status text)"
        );
        // Programs read the kind, which stays the same word.
        let json = serde_json::to_string(&status_with.problems[0]).unwrap();
        assert!(json.starts_with(r#"{"kind":"certificate","subject":"work""#), "received: {json}");
    }

    #[test]
    fn machine_notes_get_a_section_of_their_own_before_the_problems() {
        let note = |setting: &str, state: &str, exposes: bool, detail: &str| MachineNote {
            explanation: None,
            setting: setting.into(),
            state: state.into(),
            exposes,
            detail: detail.into(),
        };
        let with_notes = DaemonStatus {
            machine: vec![
                note("disk-encryption", "off", true, "BitLocker is off on C:\\"),
                note("hibernation", "unknown", false, "no answer"),
            ],
            problems: vec![Problem {
                explanation: None,
                kind: None,
                subject: "old".into(),
                message: "gone".into(),
            }],
            ..sample_status()
        };
        let text = status(Style::PLAIN, &with_notes);
        assert!(
            text.ends_with(
                "\nmachine  (notes: the agent runs the same either way)\n  \
                 disk-encryption  off      BitLocker is off on C:\\\n  \
                 hibernation      unknown  no answer\n\nproblems\n  old  gone\n"
            ),
            "(status with machine notes): expected the section before the problems | received: {text}"
        );
        assert!(!status(Style::PLAIN, &sample_status()).contains("machine"), "(no notes)");
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &with_notes));
        assert!(
            portuguese.contains("  disk-encryption  desligado"),
            "(pt-BR): expected the state translated and the setting kept | received: {portuguese}"
        );
    }

    #[test]
    fn keys_are_aligned_in_columns() {
        let keys = [
            key(
                "work",
                "ED25519",
                SshKeyState::Unlocked { remaining_seconds: Some(28_320) },
                &["local"],
            ),
            key("deploy-prod", "RSA 3072", SshKeyState::Locked, &["local", "forwarded:bastion"]),
            key("ci", "ECDSA P-256", SshKeyState::Unlocked { remaining_seconds: None }, &["wsl"]),
        ];
        assert_eq!(
            keys_table(Style::PLAIN, &keys),
            "NAME         TYPE         STATE            GATE     RETAIN  ORIGINS\n\
             work         ED25519      unlocked 7h 52m  confirm  8h      local\n\
             deploy-prod  RSA 3072     locked           confirm  8h      local, forwarded:bastion\n\
             ci           ECDSA P-256  unlocked         confirm  8h      wsl\n"
        );
    }

    #[test]
    fn a_key_its_device_keeps_reads_as_on_device() {
        let keys = [key("fido", "ED25519-SK", SshKeyState::OnDevice, &["local"])];
        let table = keys_table(Style::PLAIN, &keys);
        assert!(
            table.contains("fido  ED25519-SK  on device"),
            "(device key row): expected the state \"on device\" | received: {table}"
        );
        let table = keys_table(Style::PLAIN, &[key("new", "ED25519", SshKeyState::Other, &[])]);
        assert!(
            table.contains("new   ED25519  unknown"),
            "(key in a state of a newer agent): expected \"unknown\" | received: {table}"
        );
    }

    fn certificate(
        state: SshKeyCertificateState,
        principals: &[&str],
        valid_before: Option<u64>,
    ) -> SshKeyCertificate {
        SshKeyCertificate {
            state,
            problem: None,
            details: Some(SshKeyCertificateDetails {
                key_id: "alice@example.com".into(),
                serial: 7,
                principals: principals.iter().map(|principal| (*principal).to_owned()).collect(),
                valid_after: 1_796_652_000,
                valid_before,
                authority: "SHA256:authority".into(),
            }),
        }
    }

    #[test]
    fn a_certificate_column_appears_only_when_a_key_has_one() {
        let plain = key("work", "ED25519", SshKeyState::Locked, &["local"]);
        assert!(
            !keys_table(Style::PLAIN, std::slice::from_ref(&plain)).contains("CERTIFICATE"),
            "(keys with no certificate): expected the table as before"
        );

        let keys = [
            SshKey {
                certificate: Some(certificate(
                    SshKeyCertificateState::Offered,
                    &["alice", "deploy"],
                    Some(1_796_738_400),
                )),
                ..key("laptop", "ED25519", SshKeyState::Locked, &["local"])
            },
            plain,
            SshKey {
                certificate: Some(certificate(
                    SshKeyCertificateState::Expired,
                    &[],
                    Some(1_796_652_000),
                )),
                ..key("old", "ED25519", SshKeyState::Locked, &["local"])
            },
            SshKey {
                certificate: Some(SshKeyCertificate {
                    state: SshKeyCertificateState::Unusable,
                    problem: Some("p".into()),
                    details: None,
                }),
                ..key("bad", "ED25519", SshKeyState::Locked, &["local"])
            },
        ];
        assert_eq!(
            keys_table(Style::PLAIN, &keys),
            "NAME    TYPE     STATE   GATE     RETAIN  ORIGINS  CERTIFICATE\n\
             laptop  ED25519  locked  confirm  8h      local    alice,deploy until 2026-12-08 14:00:00 UTC\n\
             work    ED25519  locked  confirm  8h      local    -\n\
             old     ED25519  locked  confirm  8h      local    any user expired 2026-12-07 14:00:00 UTC\n\
             bad     ED25519  locked  confirm  8h      local    unusable\n"
        );
    }

    #[test]
    fn colors_do_not_shift_the_columns() {
        let keys = [
            key(
                "work",
                "ED25519",
                SshKeyState::Unlocked { remaining_seconds: Some(60) },
                &["local"],
            ),
            key("deploy", "RSA 3072", SshKeyState::Locked, &["local"]),
        ];
        let colored = keys_table(Style { color: true }, &keys);
        assert!(colored.contains("\u{1b}[32munlocked 1m\u{1b}[0m"), "received: {colored:?}");
        // Without the escape sequences the text is the plain table.
        let mut stripped = String::new();
        let mut rest = colored.as_str();
        while let Some(start) = rest.find('\u{1b}') {
            stripped.push_str(&rest[..start]);
            rest = &rest[start..];
            rest = &rest[rest.find('m').unwrap() + 1..];
        }
        stripped.push_str(rest);
        assert_eq!(stripped, keys_table(Style::PLAIN, &keys));
    }

    #[test]
    fn a_key_file_without_a_passphrase_is_not_called_locked() {
        let plain = SshKey {
            passphrase: Some(false),
            ..key("plain", "ED25519", SshKeyState::Locked, &["local"])
        };
        // An agent too old to say reads as before.
        let unknown =
            SshKey { passphrase: None, ..key("old", "ED25519", SshKeyState::Locked, &["local"]) };
        let table = keys_table(Style::PLAIN, &[plain, unknown]);
        let state_of = |name: &str| {
            let row = table.lines().find(|line| line.starts_with(name)).unwrap_or_default();
            row.split("ED25519").nth(1).unwrap_or_default().split("confirm").next().unwrap().trim()
        };
        assert_eq!(state_of("plain"), "no passphrase", "received: {table}");
        assert_eq!(state_of("old"), "locked", "received: {table}");
    }

    #[test]
    fn a_key_added_without_an_agent_shows_the_entry_and_says_when_it_is_served() {
        assert_eq!(
            file_key_written("/c/config.toml", "[keys.a]\npath = \"~/a\"\n"),
            "Added to /c/config.toml:\n\n[keys.a]\npath = \"~/a\"\n\n\
             The agent serves it once it starts.\n"
        );
    }

    #[test]
    fn no_keys_says_how_to_add_one() {
        let text = keys_table(Style::PLAIN, &[]);
        assert!(text.starts_with("No SSH keys are served."), "received: {text}");
        assert!(text.contains("`chaveiro ssh add <file>`"), "received: {text}");
    }

    #[test]
    fn no_keys_with_problems_points_at_the_status_instead_of_advising_to_add_one() {
        assert_eq!(
            no_keys_served(&NoKeys::Failed(1)),
            "No SSH keys are served: the agent reported 1 problem loading the configured keys. \
             `chaveiro status` shows it.\n"
        );
        let several = no_keys_served(&NoKeys::Failed(3));
        assert!(several.contains("reported 3 problems") && several.contains("shows them"));
        assert!(!several.contains("Add a key file"), "received: {several}");
    }

    #[test]
    fn no_keys_with_a_vault_to_open_says_how_to_open_it() {
        let locked = no_keys_served(&NoKeys::VaultLocked(None));
        assert!(locked.contains("vault is locked") && locked.contains("`chaveiro vault unlock`"));
        let logged_out = no_keys_served(&NoKeys::VaultLoggedOut(None));
        assert!(logged_out.contains("`chaveiro vault login`"), "received: {logged_out}");
        for text in [locked, logged_out] {
            assert!(!text.contains("Add a key file"), "received: {text}");
        }
    }

    #[test]
    fn public_keys_are_authorized_keys_lines() {
        let keys = [
            key("work", "ED25519", SshKeyState::Locked, &["local"]),
            key("ci", "ED25519", SshKeyState::Locked, &["local"]),
        ];
        assert_eq!(public_keys(&keys), "ssh-ed25519 AAAA work\nssh-ed25519 AAAA ci\n");
        assert_eq!(public_keys(&[]), "");
    }

    fn records() -> Vec<AuditRecord> {
        vec![
            AuditRecord {
                time: "2026-12-07T17:36:40.123Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    purpose: Some("login tester".into()),
                    host: Some("[localhost]:2222".into()),
                    origin: Some("local".into()),
                    approval: Some("passphrase".into()),
                    process: Some(AuditProcess {
                        pid: 46_208,
                        name: "ssh".into(),
                        executable: None,
                        ancestors: Vec::new(),
                    }),
                    ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T17:36:41.000Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    purpose: Some("signature git".into()),
                    origin: Some("forwarded:[localhost]:2223".into()),
                    reason: Some("origin-not-allowed".into()),
                    ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:00:00.000Z".into(),
                event: AuditEvent {
                    reason: Some("screen-lock".into()),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:05:00.000Z".into(),
                event: AuditEvent {
                    subject: Some("work".into()),
                    subject_id: Some("SHA256:abc".into()),
                    origin: Some("local".into()),
                    reason: Some("user".into()),
                    process: Some(AuditProcess {
                        pid: 5_120,
                        name: "chaveiro".into(),
                        executable: None,
                        ancestors: Vec::new(),
                    }),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
            AuditRecord {
                time: "2026-12-07T18:10:00.000Z".into(),
                event: AuditEvent {
                    reason: Some("expired".into()),
                    ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                },
            },
        ]
    }

    /// A zone 3 hours behind UTC that moves to 2 hours behind at 18:00 UTC on 2026-12-07,
    /// in the middle of [`records`].
    struct SummerTimeAtSix;

    impl UtcOffsets for SummerTimeAtSix {
        fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32> {
            const SIX_PM_UTC: u64 = 1_796_666_400; // 2026-12-07T18:00:00Z
            Some(if unix_seconds < SIX_PM_UTC { -3 * 3600 } else { -2 * 3600 })
        }
    }

    /// A system that cannot say what its offset is.
    struct UnknownOffsets;

    impl UtcOffsets for UnknownOffsets {
        fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
            None
        }
    }

    #[test]
    fn audit_records_read_as_sentences_in_columns() {
        assert_eq!(
            audit_table(Style::PLAIN, &records(), &SummerTimeAtSix),
            "TIME                      RESULT   WHAT  KEY   FOR                               FROM                        HOW                 BY\n\
             12-07 14:36:40 UTC-03:00  allowed  sign  work  login tester at [localhost]:2222  local                       passphrase          ssh (46208)\n\
             12-07 14:36:41 UTC-03:00  refused  sign  work  signature git                     forwarded:[localhost]:2223  origin-not-allowed  -\n\
             12-07 16:00:00 UTC-02:00  allowed  lock  -     -                                 -                           screen-lock         -\n\
             12-07 16:05:00 UTC-02:00  allowed  lock  work  -                                 local                       user                chaveiro (5120)\n\
             12-07 16:10:00 UTC-02:00  allowed  lock  -     -                                 -                           expired             -\n"
        );
        assert_eq!(audit_table(Style::PLAIN, &[], &SummerTimeAtSix), "The audit log is empty.\n");
    }

    #[test]
    fn a_log_with_signatures_refused_for_want_of_a_dialog_says_what_to_do() {
        let mut with_headless = records();
        with_headless[1].event.reason = Some("no-prompter".into());
        let text = audit_table(Style::PLAIN, &with_headless, &SummerTimeAtSix);
        assert!(
            text.ends_with(
                "\nno-prompter: no dialog could open. A key file: `chaveiro ssh unlock <key>` \
                 asks for the passphrase in a terminal; a key with gate = \"none\" then signs \
                 unattended. A key of the vault: `chaveiro vault unlock` asks for the master \
                 password in a terminal; a key whose item says `chaveiro.gate` = `none` then \
                 signs unattended.\n"
            ),
            "received:\n{text}"
        );
        // `ssh unlock` refuses a key of the vault (live run, issue 119): the hint names both.
        assert!(
            text.contains("A key of the vault: `chaveiro vault unlock`"),
            "(no-prompter footer): expected the way for a vault key | received:\n{text}"
        );
        assert!(!audit_table(Style::PLAIN, &records(), &SummerTimeAtSix).contains("no-prompter:"));
    }

    #[test]
    fn a_log_time_is_local_with_its_offset_or_else_utc() {
        assert_eq!(
            short_time("2026-12-07T17:36:40.123Z", &SummerTimeAtSix),
            "12-07 14:36:40 UTC-03:00"
        );
        assert_eq!(short_time("2026-12-07T17:36:40.123Z", &UnknownOffsets), "12-07 17:36:40 UTC");
    }

    #[test]
    fn time_of_another_shape_is_shown_as_it_is() {
        assert_eq!(short_time("yesterday", &SummerTimeAtSix), "yesterday");
        assert_eq!(short_time("", &SummerTimeAtSix), "");
    }

    #[test]
    fn audit_json_is_one_record_per_line() {
        let lines = audit_json_lines(&records());
        assert_eq!(lines.lines().count(), records().len());
        assert!(
            lines.starts_with(
                r#"{"time":"2026-12-07T17:36:40.123Z","action":"sign","outcome":"allowed""#
            ),
            "received: {lines}"
        );
    }

    fn chain_break(problem: AuditChainProblem, line: Option<u64>) -> AuditChainBreak {
        AuditChainBreak {
            file: "audit.jsonl.1".into(),
            line,
            problem,
            expected: "3fa1c2d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
            found: Some("99be01aa77665544".into()),
        }
    }

    #[test]
    fn an_intact_chain_reports_nothing() {
        assert_eq!(audit_chain_report(Style::PLAIN, &[]), "");
    }

    #[test]
    fn a_broken_chain_names_the_line_the_file_and_the_hashes() {
        let report = audit_chain_report(
            Style::PLAIN,
            &[
                chain_break(AuditChainProblem::Mismatch, Some(12)),
                chain_break(AuditChainProblem::Missing, Some(40)),
                chain_break(AuditChainProblem::Tail, None),
            ],
        );
        assert_eq!(
            report,
            "The audit log was changed after it was written: its hash chain breaks in 3 places.\n\
             \x20 audit.jsonl.1 line 12: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: 99be01aa77665544 (the line before it was edited, or lines between them were removed)\n\
             \x20 audit.jsonl.1 line 40: expected the hash of the line before it to be 3fa1c2d4e5f60718... | received: no hash (cut out: the lines before it carry one)\n\
             \x20 audit.jsonl.1 end: expected the newest line to hash to 3fa1c2d4e5f60718..., the one the agent wrote last | received: 99be01aa77665544 (lines were cut off the end of the log, or it was replaced)\n"
        );
    }

    #[test]
    fn one_break_is_one_place_and_a_missing_hash_reads_as_none() {
        let tail = AuditChainBreak { found: None, ..chain_break(AuditChainProblem::Tail, None) };
        let report = audit_chain_report(Style::PLAIN, &[tail]);
        assert!(report.contains("breaks in 1 place.\n"), "received: {report}");
        assert!(report.contains("received: none ("), "received: {report}");
    }

    #[test]
    fn every_outcome_and_action_has_a_word() {
        let outcomes = [
            (AuditOutcome::Allowed, "allowed"),
            (AuditOutcome::Denied, "denied"),
            (AuditOutcome::Refused, "refused"),
            (AuditOutcome::Failed, "failed"),
        ];
        for (outcome, word) in outcomes {
            assert_eq!(outcome_word(outcome).0, word);
        }
        let actions = [
            (AuditAction::Sign, "sign"),
            (AuditAction::Reveal, "reveal"),
            (AuditAction::Unlock, "unlock"),
            (AuditAction::Lock, "lock"),
            (AuditAction::Login, "login"),
            (AuditAction::Logout, "logout"),
            (AuditAction::Mutate, "mutate"),
            (AuditAction::Policy, "policy"),
            (AuditAction::Write, "write"),
            (AuditAction::Sync, "sync"),
            (AuditAction::Helper, "helper"),
            (AuditAction::Unknown, "unknown"),
        ];
        for (action, word) in actions {
            assert_eq!(action.as_str(), word);
        }
    }

    #[test]
    fn a_record_from_a_newer_agent_is_listed_with_what_is_known() {
        let line = r#"{"time":"2026-12-08T10:00:00.000Z","action":"teleport","outcome":"postponed","subject":"work","purpose":"somewhere"}"#;
        let record: AuditRecord = serde_json::from_str(line).unwrap();
        let out = audit_table(Style::PLAIN, &[record], &SummerTimeAtSix);
        let row = out.lines().nth(1).unwrap_or_default();
        for part in ["unknown", "work", "somewhere"] {
            assert!(row.contains(part), "(log line): expected {part} | received: {row}");
        }
    }

    #[test]
    fn a_policy_edit_shows_what_changed_and_how_it_was_approved() {
        let record = |outcome, approval: Option<&str>, reason: Option<&str>| AuditRecord {
            time: "2026-12-08T10:00:00.000Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                purpose: Some("gate confirm → none; retain 8h → session".into()),
                origin: Some("local".into()),
                approval: approval.map(str::to_owned),
                reason: reason.map(str::to_owned),
                ..AuditEvent::new(AuditAction::Policy, outcome)
            },
        };
        let out = audit_table(
            Style::PLAIN,
            &[
                record(AuditOutcome::Allowed, Some("passphrase"), None),
                record(AuditOutcome::Denied, None, Some("user-denied")),
            ],
            &SummerTimeAtSix,
        );
        let lines: Vec<&str> = out.lines().collect();
        for (line, how) in [(lines[1], "passphrase"), (lines[2], "user-denied")] {
            for part in ["policy", "work", "gate confirm → none; retain 8h → session", how] {
                assert!(line.contains(part), "(log line): expected {part} | received: {line}");
            }
        }
    }

    #[test]
    fn lock_and_reload_say_what_changed() {
        assert_eq!(locked(Some("work"), 1), "Locked work.\n");
        assert_eq!(locked(Some("work"), 0), "work was already locked.\n");
        assert_eq!(locked(None, 0), "No key was unlocked.\n");
        assert_eq!(locked(None, 1), "Locked 1 key.\n");
        assert_eq!(locked(None, 3), "Locked 3 keys.\n");

        assert_eq!(reloaded(Style::PLAIN, 2, &[]), "Configuration reloaded: 2 keys served.\n");
        assert_eq!(reloaded(Style::PLAIN, 1, &[]), "Configuration reloaded: 1 key served.\n");
        let problem = Problem {
            explanation: None,
            kind: Some(ProblemKind::Key),
            subject: "old".into(),
            message: "not found".into(),
        };
        assert_eq!(
            reloaded(Style::PLAIN, 0, &[problem]),
            "Configuration reloaded: no keys served.\n\nproblems\n  old  not found\n"
        );
    }

    #[test]
    fn a_missing_agent_on_linux_names_systemd_the_journal_and_the_log_file() {
        let control = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/control.sock"));
        let log = Path::new("/home/ana/.local/state/chaveiro/agent.log");
        assert_eq!(
            agent_not_running(System::Linux, &control, log, None),
            "the agent is not running (nothing listens on /run/user/1000/chaveiro/control.sock).\n\
             Start it with `chaveiro-agent`, or with `systemctl --user start chaveiro-agent` once \
             `chaveiro autostart enable` has installed its service.\n\
             If it stops at once, its errors are in /home/ana/.local/state/chaveiro/agent.log and \
             in `journalctl --user -u chaveiro-agent`. `chaveiro-agent --check` validates the \
             configuration without starting it."
        );
    }

    #[test]
    fn a_missing_agent_on_windows_and_macos_names_the_log_file_and_no_systemd() {
        let pipe = Endpoint::NamedPipe("chaveiro-ana-control".into());
        let log = Path::new("C:/Users/ana/AppData/Local/chaveiro/agent.log");
        let text = agent_not_running(System::Windows, &pipe, log, None);
        assert_eq!(
            text,
            "the agent is not running (nothing listens on \\\\.\\pipe\\chaveiro-ana-control).\n\
             Start it with `chaveiro-agent`.\n\
             If it stops at once, its errors are in C:/Users/ana/AppData/Local/chaveiro/agent.log. \
             `chaveiro-agent --check` validates the configuration without starting it."
        );
        let socket = Endpoint::UnixSocket(PathBuf::from("/Users/ana/.chaveiro/control.sock"));
        let text = agent_not_running(System::MacOs, &socket, Path::new("/log/agent.log"), None);
        assert!(!text.contains("systemctl") && !text.contains("journalctl"), "{text}");
        assert!(text.contains("errors are in /log/agent.log."), "{text}");
    }

    #[test]
    fn a_missing_agent_names_an_endpoint_variable_set_in_this_shell() {
        let pipe = Endpoint::NamedPipe("sandbox-control".into());
        let text = agent_not_running(
            System::Windows,
            &pipe,
            Path::new("agent.log"),
            Some(("CHAVEIRO_PIPE_PREFIX", "sandbox")),
        );
        assert!(
            text.ends_with(
                "\nCHAVEIRO_PIPE_PREFIX is set in this shell (sandbox), so this looked for the \
                 agent started with it. Unset it to reach an agent started without."
            ),
            "{text}"
        );
        assert_eq!(endpoint_variable(System::Windows), "CHAVEIRO_PIPE_PREFIX");
        assert_eq!(endpoint_variable(System::Linux), "CHAVEIRO_RUNTIME_DIR");
        assert_eq!(endpoint_variable(System::MacOs), "CHAVEIRO_RUNTIME_DIR");
    }

    #[test]
    fn setup_gives_the_lines_to_paste_for_each_kind_of_endpoint() {
        let socket = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock"));
        let text = ssh_setup(Style::PLAIN, &socket, None);
        assert!(
            text.contains("        IdentityAgent /run/user/1000/chaveiro/agent.sock\n"),
            "{text}"
        );
        assert!(
            text.contains("    export SSH_AUTH_SOCK=/run/user/1000/chaveiro/agent.sock\n"),
            "{text}"
        );
        // The Windows-only settings are not for a system whose git reaches a socket.
        assert!(!text.contains("core.sshCommand") && !text.contains("gpg.ssh.program"), "{text}");

        let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
        let text = ssh_setup(Style::PLAIN, &pipe, None);
        // Forward slashes: the OpenSSH configuration parser eats a backslash.
        assert!(text.contains("        IdentityAgent //./pipe/chaveiro-ana-agent\n"), "{text}");
        assert!(
            text.contains("    setx SSH_AUTH_SOCK \\\\.\\pipe\\chaveiro-ana-agent\n"),
            "{text}"
        );
        assert!(text.contains("git config --global core.sshCommand"), "{text}");
    }

    #[test]
    fn setup_says_ssh_add_reads_only_the_environment() {
        for agent in [
            Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
            Endpoint::NamedPipe("chaveiro-ana-agent".into()),
        ] {
            let text = ssh_setup(Style::PLAIN, &agent, None);
            assert!(
                text.contains(
                    "ssh-add and other programs that only read the environment ignore IdentityAgent. For them:\n"
                ),
                "(environment paragraph): expected it to name ssh-add and IdentityAgent | received:\n{text}"
            );
            assert!(
                text.ends_with(
                    "Then, with SSH_AUTH_SOCK set, `ssh-add -l` lists the keys the agent serves.\n"
                ),
                "(last line): expected the check to need SSH_AUTH_SOCK | received:\n{text}"
            );
        }
        let pipe = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("p".into()), None);
        assert!(
            pipe.contains("setx only reaches terminals opened after it: open a new one.\n"),
            "(setx): expected the new-terminal note | received:\n{pipe}"
        );
    }

    #[test]
    fn setup_gives_the_git_settings_to_sign_commits_with_the_agent() {
        for agent in [
            Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/agent.sock")),
            Endpoint::NamedPipe("chaveiro-ana-agent".into()),
        ] {
            let text = ssh_setup(Style::PLAIN, &agent, None);
            for line in [
                // Regression: signatures made as printed did not verify.
                "    git config --global gpg.ssh.allowedSignersFile \"~/.ssh/allowed_signers\"\n",
                "    git config --global gpg.format ssh\n",
                "    git config --global user.signingkey \"key::ssh-ed25519 AAAA...\"\n",
            ] {
                assert!(text.contains(line), "expected {line:?} | received:\n{text}");
            }
            assert!(
                text.contains("with one line of `chaveiro ssh keys --public`"),
                "(signing key): expected where the key comes from | received:\n{text}"
            );
        }
    }

    #[test]
    fn setup_notes_say_the_openssh_pipe_and_wsl_only_when_they_apply() {
        assert_eq!(ssh_setup_notes(Style::PLAIN, false, &[]), "");
        let text = ssh_setup_notes(Style::PLAIN, true, &["Ubuntu".into()]);
        for part in ["needs no IdentityAgent", "chaveiro wsl install"] {
            assert!(text.contains(part), "(notes): expected {part:?} | received: {text}");
        }
    }

    #[test]
    fn wsl_steps_name_the_install_command_and_the_setting() {
        let text = wsl_steps(Style::PLAIN, &["Debian".into(), "Ubuntu".into()]);
        for part in ["(Debian, Ubuntu)", "chaveiro wsl install", "chaveiro.origins"] {
            assert!(text.contains(part), "(steps): expected {part:?} | received: {text}");
        }
    }

    #[test]
    fn setup_names_the_openssh_it_found_quoted_as_git_needs_it() {
        let scratch = chaveiro_platform::scratch_directory::ScratchDirectory::created("render-ssh");
        let directory = scratch.path().join("Program Files");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("ssh.exe"), "").unwrap();
        std::fs::write(directory.join("ssh-keygen.exe"), "").unwrap();
        let openssh = OpenSsh::first_of(&[directory]).unwrap();

        let text = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("p".into()), Some(&openssh));

        let ssh = format!("core.sshCommand \"'{}'\"\n", openssh.ssh());
        let keygen = format!("gpg.ssh.program \"{}\"\n", openssh.keygen());
        assert!(text.contains(&ssh) && text.contains(&keygen), "received: {text}");
    }

    #[test]
    fn setup_on_windows_covers_commit_signing_too() {
        // git signs with ssh-keygen, and the one it ships cannot reach a pipe either.
        let text = ssh_setup(Style::PLAIN, &Endpoint::NamedPipe("chaveiro-ana-agent".into()), None);
        assert!(
            text.contains(
                "    git config --global gpg.ssh.program C:/Windows/System32/OpenSSH/ssh-keygen.exe\n"
            ),
            "expected the gpg.ssh.program setting | received:\n{text}"
        );
    }

    #[test]
    fn a_generated_password_whose_sync_failed_says_to_sync_before_reading_it() {
        let answer = |sync_problem: Option<&str>| VaultWritten {
            item: "Mail".into(),
            item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            sync_problem: sync_problem.map(str::to_owned),
            deleted_for_good: false,
        };
        assert_eq!(
            vault_written(Written::Created("login"), &answer(None), true, None),
            "Saved the new login Mail (3f1c2a9e). Its password was generated: `chaveiro vault \
             get 3f1c2a9e` prints it.\n"
        );
        assert_eq!(
            vault_written(Written::Edited, &answer(Some("(sync): offline")), true, None),
            "Saved the changes to Mail (3f1c2a9e). Its password was generated: run `chaveiro \
             vault sync`, then `chaveiro vault get 3f1c2a9e` prints it.\nThe server has it, but \
             this device does not show it yet: (sync): offline. `chaveiro vault sync` brings \
             it.\n"
        );
        assert_eq!(
            vault_written(Written::Trashed, &answer(None), false, None),
            "Moved Mail (3f1c2a9e) to the trash; `chaveiro vault restore 3f1c2a9e` brings it \
             back.\n"
        );
        assert_eq!(
            vault_written(Written::Created("card"), &answer(None), false, None),
            "Saved the new card Mail (3f1c2a9e).\n"
        );
        assert_eq!(
            vault_written(Written::Restored, &answer(None), false, None),
            "Brought Mail (3f1c2a9e) back from the trash.\n"
        );
    }

    #[test]
    fn a_move_says_where_the_item_and_the_original_are() {
        let answer = |deleted_for_good, sync_problem: Option<&str>| VaultMoved {
            item: "GitHub".into(),
            from: "home".into(),
            from_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            to: "work".into(),
            to_id: "3f1c2a9e-0000-4000-8000-000000000000".into(),
            deleted_for_good,
            sync_problem: sync_problem.map(str::to_owned),
            sync_problem_vaults: Vec::new(),
            merged: false,
        };
        assert_eq!(
            vault_moved(&VaultMoved { merged: true, ..answer(false, None) }),
            "Merged GitHub into the item 3f1c2a9e of the vault work. The original is in the \
             trash of home (47899195).\n"
        );
        assert_eq!(
            vault_moved(&answer(false, None)),
            "Moved GitHub to the vault work (3f1c2a9e). The original is in the trash of home \
             (47899195).\n"
        );
        assert_eq!(
            vault_moved(&answer(true, Some("offline"))),
            "Moved GitHub to the vault work (3f1c2a9e). The original in home (47899195) is \
             deleted for good: that database has no recycle bin.\nThe server has it, but this \
             device does not show it yet: offline.\n",
            "(agent older than the vaults to sync): expected no command"
        );
        for vaults in [&["work"][..], &["home"], &["work", "home"]] {
            let text = vault_moved(&VaultMoved {
                sync_problem_vaults: vaults.iter().map(|&vault| vault.to_owned()).collect(),
                ..answer(false, Some("offline"))
            });
            let (_, hints) = text.split_once("yet: offline.\n").unwrap();
            let expected: String = vaults
                .iter()
                .map(|vault| {
                    format!(
                        "`chaveiro vault sync --vault {vault}` brings what changed in {vault}.\n"
                    )
                })
                .collect();
            assert_eq!(hints, expected, "(to sync: {vaults:?})");
        }
    }

    #[test]
    fn browser_profiles_are_listed_and_an_unchecked_list_says_so() {
        let edge = BrowserProfile {
            name: "Edge (Work)".into(),
            fingerprint: "SHA256:abc".into(),
            paired_at: 1_790_000_000,
        };
        let shown = |profiles: &[BrowserProfile], verified| {
            browser_profiles(Style::PLAIN, profiles, verified, &UnknownOffsets)
        };
        let checked = shown(std::slice::from_ref(&edge), true);
        for part in ["BROWSER", "Edge (Work)", "SHA256:abc", "2026-09-21"] {
            assert!(checked.contains(part), "({part}): expected it | received:\n{checked}");
        }
        assert!(!checked.contains("not checked"), "(unlocked) received:\n{checked}");
        assert!(shown(std::slice::from_ref(&edge), false).contains("not checked yet"));
        assert_eq!(shown(&[], true), "No browser is paired with the vault.\n");
        assert!(browser_revoked(&edge).starts_with("Revoked Edge (Work)."));
    }

    #[test]
    fn a_remove_that_deleted_for_good_does_not_promise_a_restore() {
        let answer = VaultWritten {
            item: "Doomed".into(),
            item_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            sync_problem: None,
            deleted_for_good: true,
        };
        let text = vault_written(Written::Trashed, &answer, false, None);
        assert_eq!(text, "Deleted Doomed (47899195) for good; it cannot be restored.\n");
        assert!(
            !text.contains("trash") && !text.contains("vault restore"),
            "(rm answer, no recycle bin): expected no mention of the trash or a restore | \
             received: {text}"
        );
        // The same answer in Portuguese keeps the name, the id and the finality.
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            vault_written(Written::Trashed, &answer, false, None)
        });
        assert!(
            portuguese.contains("Doomed")
                && portuguese.contains("47899195")
                && portuguese.contains("de vez")
                && !portuguese.contains("lixeira"),
            "(rm answer, no recycle bin, pt-BR): expected the item, its id and a deletion \
             with no trash | received: {portuguese}"
        );
    }

    #[test]
    fn the_trash_listing_says_when_it_is_empty_and_lists_like_the_vault() {
        assert_eq!(trashed_items(Style::PLAIN, &[], None), "The trash is empty.\n");
        assert_eq!(
            trashed_items(Style::PLAIN, &[], Some("git")),
            "No item in the trash matches \"git\".\n"
        );
        let item = VaultItem {
            id: "3f1c2a9e-77aa".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: Vec::new(),
            favorite: false,
            folder: None,
            filled_fields: None,
            custom_fields: None,
            edit_refusal: None,
            trash_refusal: None,
            card: None,
            identity: None,
            reprompt: false,
            password_hidden: false,
            attachments: Vec::new(),
        };
        let items = [item];
        assert_eq!(
            trashed_items(Style::PLAIN, &items, None),
            vault_items(Style::PLAIN, &items, None)
        );
    }

    #[test]
    fn the_folder_listing_is_a_table_and_says_when_there_is_nothing_to_list() {
        assert_eq!(vault_folders(Style::PLAIN, &[], false), "The database has no folders.\n");
        assert_eq!(vault_folders(Style::PLAIN, &[], true), "The recycle bin holds no folders.\n");
        let folders = [
            VaultFolder { path: "Work".into(), items: 3, trashed: false },
            VaultFolder { path: "Work/Servers".into(), items: 12, trashed: false },
        ];
        let text = vault_folders(Style::PLAIN, &folders, false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "(folder table): expected a header and two rows | {text}");
        assert!(
            lines[0].starts_with("FOLDER") && lines[0].trim_end().ends_with("ITEMS"),
            "(folder table header): expected FOLDER and ITEMS | received: {}",
            lines[0]
        );
        assert!(
            lines[1].starts_with("Work ") && lines[1].trim_end().ends_with('3'),
            "(folder table row): expected Work and 3 | received: {}",
            lines[1]
        );
        assert!(
            lines[2].starts_with("Work/Servers") && lines[2].trim_end().ends_with("12"),
            "(folder table row): expected Work/Servers and 12 | received: {}",
            lines[2]
        );
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            vault_folders(Style::PLAIN, &folders, false)
        });
        assert!(
            portuguese.starts_with("PASTA") && portuguese.contains("Work/Servers"),
            "(folder table, pt-BR): expected the translated header and the paths | \
             received: {portuguese}"
        );
    }

    #[test]
    fn a_short_item_id_is_cut_to_its_length_and_a_shorter_one_is_kept() {
        let long = "x".repeat(SHORT_ITEM_ID_LENGTH + 1);
        assert_eq!(short_item_id(&long), "x".repeat(SHORT_ITEM_ID_LENGTH));
        assert_eq!(short_item_id("ab"), "ab");
    }

    #[test]
    fn a_header_row_dims_every_title_and_keeps_their_order() {
        let row = header_row(&["NAME", "ID"]);
        let titles: Vec<&str> = row.iter().map(|(title, _)| title.as_str()).collect();
        assert_eq!(titles, ["NAME", "ID"]);
        assert!(
            row.iter().all(|(_, tone)| matches!(tone, Some(Tone::Dim))),
            "(header row {titles:?}): expected every title dimmed"
        );
    }

    #[test]
    fn a_hint_names_the_chosen_vault_after_its_arguments() {
        assert_eq!(in_vault("chaveiro vault sync", None), "chaveiro vault sync");
        assert_eq!(
            in_vault("chaveiro vault sync", Some("a b")),
            "chaveiro vault sync --vault \"a b\""
        );
        let item_id = "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60";
        let login = |problem: Option<&str>| {
            let answer = VaultWritten {
                item: "Mail".into(),
                item_id: item_id.into(),
                sync_problem: problem.map(str::to_owned),
                deleted_for_good: false,
            };
            vault_written(Written::Created("login"), &answer, true, Some("work"))
        };
        let removed = VaultFolderWritten {
            folder: "Old Servers".into(),
            now_at: None,
            items: 1,
            deleted_for_good: false,
            items_kept: false,
            sync_problem: None,
        };
        for (text, command) in [
            (login(None), "get 3f1c2a9e --vault work"),
            (login(Some("offline")), "get 3f1c2a9e --vault work"),
            (login(Some("offline")), "sync --vault work"),
            (
                vault_folder_written(FolderChange::Removed, &removed, Some("work")),
                "folder restore \"Old Servers\" --vault work",
            ),
        ] {
            let expected = format!("`chaveiro vault {command}`");
            assert!(text.contains(&expected), "expected {expected} | received: {text}");
        }
    }

    #[test]
    fn a_sync_problem_is_appended_only_when_there_is_one() {
        let mut text = "Saved.\n".to_owned();
        push_sync_problem(&mut text, None, None);
        assert_eq!(text, "Saved.\n", "(no sync problem): expected the text as it was");
        push_sync_problem(&mut text, Some("offline"), None);
        assert_eq!(
            text,
            "Saved.\nThe server has it, but this device does not show it yet: offline. \
             `chaveiro vault sync` brings it.\n"
        );
    }

    #[test]
    fn an_emptied_server_trash_counts_what_stays() {
        let text = vault_trash_emptied(
            &VaultTrashEmptied { items: 2, folders: 0, left: 1, sync_problem: None },
            None,
        );
        assert_eq!(
            text,
            "Deleted 2 items from the trash for good; nothing can restore them.\n\
             1 item that cannot be deleted from here stays in the trash.\n"
        );
    }

    #[test]
    fn a_trash_emptied_answer_counts_what_went_in_each_language() {
        let answer =
            |items, folders| VaultTrashEmptied { items, folders, left: 0, sync_problem: None };
        assert_eq!(
            vault_trash_emptied(&answer(1, 1), None),
            "Emptied the recycle bin: deleted 1 item and 1 folder for good; nothing can \
             restore them.\n"
        );
        assert_eq!(
            vault_trash_emptied(&answer(4, 0), None),
            "Deleted 4 items from the trash for good; nothing can restore them.\n"
        );
        let offline = VaultTrashEmptied {
            items: 2,
            folders: 0,
            left: 0,
            sync_problem: Some("offline".into()),
        };
        assert!(
            vault_trash_emptied(&offline, None).ends_with(
                "The server has it, but this device does not show it yet: offline. \
                 `chaveiro vault sync` brings it.\n"
            ),
            "(sync problem): expected it named"
        );
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || vault_trash_emptied(&answer(1, 3), None));
        assert!(
            portuguese.contains("ixeira")
                && portuguese.contains("1 item")
                && portuguese.contains("3 pastas")
                && portuguese != vault_trash_emptied(&answer(1, 3), None),
            "(pt-BR): expected a translation that counts 1 item and 3 pastas | received: \
             {portuguese}"
        );
    }

    #[test]
    fn a_folder_write_answer_names_the_folder_and_where_it_went_in_each_language() {
        let answer = |now_at: Option<&str>, deleted_for_good, sync_problem: Option<&str>| {
            VaultFolderWritten {
                folder: "Work/Old Servers".into(),
                now_at: now_at.map(str::to_owned),
                items: 1,
                deleted_for_good,
                items_kept: false,
                sync_problem: sync_problem.map(str::to_owned),
            }
        };
        // One item reads in the singular, and a path that a shell would split is quoted in
        // the command that brings the folder back.
        assert_eq!(
            vault_folder_written(
                FolderChange::Removed,
                &answer(Some("Old Servers"), false, None),
                None
            ),
            "Moved the folder Work/Old Servers and its 1 item to the recycle bin; `chaveiro \
             vault folder restore \"Old Servers\"` brings it back.\n"
        );
        assert_eq!(
            vault_folder_written(
                FolderChange::Renamed,
                &answer(Some("Work/Racks"), false, Some("offline")),
                None
            ),
            "Renamed the folder Work/Old Servers to Work/Racks.\nThe server has it, but this \
             device does not show it yet: offline. `chaveiro vault sync` brings it.\n"
        );
        let deleted = vault_folder_written(FolderChange::Removed, &answer(None, true, None), None);
        assert!(
            !deleted.contains("recycle bin") && !deleted.contains("restore \""),
            "(remove, no recycle bin): expected no promise of a restore | received: {deleted}"
        );
        for (change, now_at, deleted_for_good, word) in [
            (FolderChange::Renamed, Some("Work/Racks"), false, "Work/Racks"),
            (FolderChange::Moved, Some("Racks"), false, "Racks"),
            (FolderChange::Removed, Some("Old Servers"), false, "lixeira"),
            (FolderChange::Removed, None, true, "de vez"),
            (FolderChange::Restored, Some("Work/Old Servers"), false, "lixeira"),
        ] {
            let portuguese = rendered_in(Language::BrazilianPortuguese, || {
                vault_folder_written(change, &answer(now_at, deleted_for_good, None), None)
            });
            let english =
                vault_folder_written(change, &answer(now_at, deleted_for_good, None), None);
            assert!(
                portuguese != english
                    && portuguese.contains("Work/Old Servers")
                    && portuguese.contains(word)
                    && (deleted_for_good || !portuguese.contains("de vez")),
                "({change:?}, pt-BR): expected a translation that names the folder and {word} | \
                 received: {portuguese}"
            );
        }
    }

    fn history_of_two() -> VaultHistory {
        use chaveiro_proto::VaultHistoryVersion;
        VaultHistory {
            id: "a1".into(),
            item: "GitHub".into(),
            versions: vec![
                VaultHistoryVersion {
                    number: 1,
                    saved: Some("2026-12-07T17:09:14.000Z".into()),
                    differs: vec![
                        VaultHistoryField::Password,
                        VaultHistoryField::Custom { name: "Pin".into() },
                    ],
                },
                VaultHistoryVersion { number: 2, saved: None, differs: Vec::new() },
            ],
        }
    }

    #[test]
    fn the_history_lists_each_version_with_its_local_time_and_the_fields_it_differs_in() {
        assert_eq!(
            vault_history(Style::PLAIN, &history_of_two(), &SummerTimeAtSix),
            "VERSION  SAVED                          DIFFERS IN\n\
             1        2026-12-07 14:09:14 UTC-03:00  password, field Pin\n\
             2        -                              nothing: it equals the item\n"
        );
        // Without an offset the time stays in UTC, said so.
        assert!(
            vault_history(Style::PLAIN, &history_of_two(), &UnknownOffsets)
                .contains("2026-12-07 17:09:14 UTC "),
            "(no offset): expected the UTC time"
        );
        let none = VaultHistory { versions: Vec::new(), ..history_of_two() };
        assert_eq!(
            vault_history(Style::PLAIN, &none, &UnknownOffsets),
            "GitHub has no earlier versions.\n"
        );
    }

    #[test]
    fn the_history_reads_in_portuguese_with_the_field_names_translated() {
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            vault_history(Style::PLAIN, &history_of_two(), &SummerTimeAtSix)
        });
        for word in ["VERSÃO", "SALVA", "senha", "campo Pin", "idêntica"] {
            assert!(
                portuguese.contains(word),
                "(pt-BR): expected {word:?} | received: {portuguese}"
            );
        }
    }

    #[test]
    fn a_history_write_says_what_it_did_to_the_versions_in_each_language() {
        let answer = |number, removed, versions| VaultHistoryWritten {
            item: "GitHub".into(),
            number,
            removed,
            versions,
            sync_problem: None,
        };
        assert_eq!(
            vault_history_written(HistoryChange::Restored, &answer(Some(1), 0, 3), None),
            "Restored version 1 of GitHub. The item as it was is now version 3, so restoring \
             that one undoes this.\n"
        );
        assert_eq!(
            vault_history_written(HistoryChange::Removed, &answer(Some(2), 1, 1), None),
            "Deleted version 2 of GitHub for good; 1 earlier version remains.\n"
        );
        assert_eq!(
            vault_history_written(HistoryChange::Removed, &answer(Some(2), 1, 4), None),
            "Deleted version 2 of GitHub for good; 4 earlier versions remain.\n"
        );
        assert_eq!(
            vault_history_written(HistoryChange::Removed, &answer(None, 3, 0), None),
            "Deleted the 3 earlier versions of GitHub for good.\n"
        );
        for (change, written, english_word, word) in [
            (HistoryChange::Restored, answer(Some(1), 0, 3), "Restored", "estaurada"),
            (HistoryChange::Removed, answer(Some(2), 1, 1), "Deleted", "de vez"),
            (HistoryChange::Removed, answer(None, 3, 0), "Deleted", "de vez"),
        ] {
            let english = vault_history_written(change, &written, None);
            let portuguese = rendered_in(Language::BrazilianPortuguese, || {
                vault_history_written(change, &written, None)
            });
            assert!(
                english.contains(english_word)
                    && portuguese != english
                    && portuguese.contains("GitHub")
                    && portuguese.contains(word),
                "({change:?}, pt-BR): expected a translation that names the item and {word:?} | \
                 received: {portuguese}"
            );
        }
    }

    #[test]
    fn a_word_of_a_command_is_quoted_when_a_shell_would_split_or_expand_it() {
        for (text, word) in [
            ("Work/Servers", "Work/Servers"),
            ("Old Servers", "\"Old Servers\""),
            ("a$b", "\"a\\$b\""),
            ("say \"hi\"", "\"say \\\"hi\\\"\""),
            ("", "\"\""),
        ] {
            assert_eq!(command_word(text), word, "(command_word {text:?})");
        }
    }

    /// Renders `output` in `language`, the way the process would after startup.
    #[test]
    fn the_status_words_the_agents_reasons_in_the_readers_language() {
        use chaveiro_proto::Explanation;
        let why = Explanation::BitLockerOff { root: r"C:\".to_owned() };
        let mut report = sample_status();
        report.configuration = Some(ConfigurationStatus {
            verified: false,
            detail: Explanation::BaselineMissing.english(),
            explanation: Some(Explanation::BaselineMissing),
        });
        report.machine = vec![MachineNote {
            setting: "disk-encryption".to_owned(),
            state: "off".to_owned(),
            exposes: true,
            detail: why.english(),
            explanation: Some(why),
        }];

        let text = rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &report));

        for expected in ["ainda não há referência", r"o BitLocker está desativado em C:\"] {
            assert!(text.contains(expected), "(status): expected {expected:?} | received: {text}");
        }
    }

    fn rendered_in(language: Language, output: impl FnOnce() -> String) -> String {
        with_language(language, output)
    }

    /// Asserts that `output` differs between the languages that have a catalog, and that each
    /// text still carries every `fill`: the user's data the sentence is built around.
    fn assert_translated_around(what: &str, fill: &[&str], output: impl Fn() -> String) {
        let english = rendered_in(Language::English, &output);
        for language in Language::ALL {
            let text = rendered_in(language, &output);
            for value in fill {
                assert!(
                    text.contains(value),
                    "({what}, {tag}): expected {value:?} in the text | received:\n{text}",
                    tag = language.tag()
                );
            }
            assert!(
                !text.contains('{') || english.contains('{'),
                "({what}, {tag}): expected every placeholder filled | received:\n{text}",
                tag = language.tag()
            );
            if language != Language::English {
                assert_ne!(
                    text,
                    english,
                    "({what}, {tag}): expected words that differ from English | received the same",
                    tag = language.tag()
                );
            }
        }
    }

    #[test]
    fn the_rows_of_the_credential_store_and_the_helpers_read_in_each_language() {
        let status_with = DaemonStatus {
            credential_store: Some("Secret Service, collection \"Login\"".into()),
            helpers_readable: Some(true),
            ..sample_status()
        };
        assert_translated_around(
            "status with a store and readable helpers",
            &["Secret Service, collection \"Login\""],
            || status(Style::PLAIN, &status_with),
        );
        let sealed = DaemonStatus { helpers_readable: Some(false), ..sample_status() };
        assert_translated_around("status with sealed helpers", &[], || {
            helpers_readable_words(Style::PLAIN, false)
        });
        assert_translated_around("status row of sealed helpers", &[], || {
            status(Style::PLAIN, &sealed)
        });
    }

    #[test]
    fn the_headline_of_a_broken_chain_counts_places_in_each_language() {
        let place = || chain_break(AuditChainProblem::Mismatch, Some(12));
        for (places, headline) in [(1, "se rompe em 1 ponto."), (2, "se rompe em 2 pontos.")] {
            let breaks: Vec<_> = (0..places).map(|_| place()).collect();
            let report = rendered_in(Language::BrazilianPortuguese, || {
                audit_chain_report(Style::PLAIN, &breaks)
            });
            assert!(
                report.lines().next().is_some_and(|first| first.ends_with(headline)),
                "(breaks {places}): expected a first line ending in {headline:?} | received:\n{report}"
            );
            // The line under it is a diagnostic, English in every language.
            assert!(
                report.contains("expected the hash of the line before it to be"),
                "(breaks {places}): expected the diagnostic line unchanged | received:\n{report}"
            );
        }
    }

    #[test]
    fn durations_in_portuguese_spell_minutes_the_brazilian_way() {
        let cases =
            [(45, "45s"), (60, "1min"), (11_520, "3h 12min"), (3600, "1h"), (187_200, "2d 4h")];
        for (seconds, expected) in cases {
            assert_eq!(
                rendered_in(Language::BrazilianPortuguese, || human_duration(seconds)),
                expected,
                "seconds {seconds}"
            );
        }
    }

    #[test]
    fn the_status_reads_in_each_language_around_the_same_facts() {
        let with_vault =
            DaemonStatus { vault: Some(sample_vault(VaultState::Unlocked)), ..sample_status() };
        assert_translated_around(
            "status",
            &["0.1.0", "4242", "3h 12", "/usr/bin/chaveiro-prompt", "ana@example.com"],
            || status(Style::PLAIN, &with_vault),
        );
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || status(Style::PLAIN, &with_vault));
        assert!(
            portuguese.starts_with("chaveiro-agent 0.1.0 · pid 4242 · ativo há 3h 12min\n"),
            "(status, pt-BR): expected the heading in Portuguese | received:\n{portuguese}"
        );
        assert!(
            portuguese.contains("  chaves    servidas: 2, desbloqueadas: 1\n"),
            "(status, pt-BR): expected the keys row | received:\n{portuguese}"
        );
        assert!(
            portuguese.contains(
                "  cofre     desbloqueado · ana@example.com em https://vault.example.com\n"
            ),
            "(status, pt-BR): expected the vault row | received:\n{portuguese}"
        );
    }

    #[test]
    fn rows_stay_aligned_when_a_label_is_wider_than_the_default() {
        let mut out = String::new();
        write_rows(
            &mut out,
            Style::PLAIN,
            &[("estado", "bloqueado".to_owned()), ("sincronização", "agora".to_owned())],
        );
        assert_eq!(out, "  estado         bloqueado\n  sincronização  agora\n");
    }

    #[test]
    fn the_vault_in_each_language_names_its_state_and_account() {
        let vault = sample_vault(VaultState::Locked);
        assert_translated_around(
            "vault status",
            &["https://vault.example.com", "ana@example.com"],
            || vault_status(Style::PLAIN, &vault),
        );
        assert_translated_around("vault unlocked", &["ana@example.com"], || {
            vault_unlocked(&vault, true)
        });
        assert_translated_around("vault already unlocked", &[], || vault_unlocked(&vault, false));
        assert_translated_around("vault logged in", &["ana@example.com"], || {
            vault_logged_in(&vault, true, None)
        });
        assert_translated_around("vault already logged in", &["ana@example.com"], || {
            vault_logged_in(&vault, false, None)
        });
        assert_translated_around("vault locked", &[], || vault_locked(&vault));
        assert_translated_around("vault synced", &[], || vault_synced(&vault));
        for recorded in [true, false] {
            let approved = VaultSourceApproved {
                approved: vec![chaveiro_proto::ApprovedVaultSource {
                    vault: "work".into(),
                    source: "vault.attacker.example (ana@example.com)".into(),
                }],
                recorded,
            };
            assert_translated_around(
                "vault sources approved",
                &["work", "vault.attacker.example (ana@example.com)"],
                || vault_sources_approved(&approved),
            );
        }
        assert_translated_around("vault logged out", &[], vault_logged_out);
        assert_translated_around("window opened", &[], || window_opened(true));
        assert_translated_around("window opened now", &[], || window_opened(false));
        let portuguese =
            rendered_in(Language::BrazilianPortuguese, || vault_status(Style::PLAIN, &vault));
        assert_eq!(
            portuguese,
            "cofre https://vault.example.com\n\
             \x20 estado      bloqueado\n\
             \x20 conta       ana@example.com\n\
             \x20 chaves ssh  2 chaves SSH servidas\n"
        );
    }

    #[test]
    fn what_was_written_in_the_vault_is_said_in_each_language() {
        let answer = VaultWritten {
            item: "Mail".into(),
            item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            sync_problem: None,
            deleted_for_good: false,
        };
        for (what, written, generated) in [
            ("created", Written::Created("login"), true),
            ("edited", Written::Edited, false),
            ("trashed", Written::Trashed, false),
            ("restored", Written::Restored, false),
        ] {
            assert_translated_around(what, &["Mail", "3f1c2a9e"], || {
                vault_written(written, &answer, generated, None)
            });
        }
        assert_eq!(
            rendered_in(Language::BrazilianPortuguese, || vault_written(
                Written::Trashed,
                &answer,
                false,
                None
            )),
            "Movido para a lixeira: Mail (3f1c2a9e); `chaveiro vault restore 3f1c2a9e` o restaura.\n"
        );
    }

    #[test]
    fn a_new_ssh_key_says_whether_the_agent_serves_it_in_each_language() {
        let answer =
            |sync_problem: Option<&str>, served, not_served: Option<&str>| VaultSshKeyCreated {
                item: "deploy".into(),
                item_id: "7f1e2d3c-0000-4000-8000-000000000001".into(),
                public_key: "ssh-ed25519 AAAA deploy".into(),
                fingerprint: "SHA256:xyz".into(),
                algorithm: "ED25519".into(),
                sync_problem: sync_problem.map(str::to_owned),
                served,
                not_served: not_served.map(str::to_owned),
            };
        let cases = [
            ("served", answer(None, true, None)),
            ("not synced", answer(Some("offline"), false, None)),
            ("not served, with a reason", answer(None, false, Some("another key is the same"))),
            ("not served, no reason", answer(None, false, None)),
        ];
        for (what, created) in cases {
            assert_translated_around(
                what,
                &["deploy", "7f1e2d3c", "SHA256:xyz", "ssh-ed25519 AAAA deploy\n"],
                || ssh_key_created(&created, None),
            );
        }
        // The pointer used when the agent gives no reason is translated like the rest.
        let text = rendered_in(Language::BrazilianPortuguese, || {
            ssh_key_created(&answer(None, false, None), None)
        });
        assert!(
            text.contains("O agente não a serve: `chaveiro status` diz por quê."),
            "(not served, pt-BR): expected the pointer in Portuguese | received:\n{text}"
        );
    }

    #[test]
    fn plural_messages_follow_the_count_in_each_language() {
        let portuguese =
            |work: &dyn Fn() -> String| rendered_in(Language::BrazilianPortuguese, work);
        assert_eq!(portuguese(&|| locked(None, 0)), "Nenhuma chave estava desbloqueada.\n");
        assert_eq!(portuguese(&|| locked(None, 1)), "1 chave bloqueada.\n");
        assert_eq!(portuguese(&|| locked(None, 3)), "3 chaves bloqueadas.\n");
        assert_eq!(portuguese(&|| locked(Some("work"), 1)), "Chave bloqueada: work.\n");
        assert_eq!(portuguese(&|| locked(Some("work"), 0)), "work já estava bloqueada.\n");
        assert_eq!(
            portuguese(&|| reloaded(Style::PLAIN, 1, &[])),
            "Configuração recarregada: 1 chave servida.\n"
        );
        assert_eq!(
            portuguese(&|| reloaded(Style::PLAIN, 2, &[])),
            "Configuração recarregada: 2 chaves servidas.\n"
        );
        assert_eq!(
            portuguese(&|| reloaded(Style::PLAIN, 0, &[])),
            "Configuração recarregada: nenhuma chave servida.\n"
        );
        assert_eq!(
            portuguese(&|| ssh_unlocked("work", true, Some(5400))),
            "work já estava desbloqueada, por mais 1h 30min.\n"
        );
        assert_eq!(
            portuguese(&|| ssh_unlocked("work", false, None)),
            "work desbloqueada até ser bloqueada.\n"
        );
    }

    #[test]
    fn the_tables_in_each_language_keep_their_columns() {
        let keys = [
            key(
                "work",
                "ED25519",
                SshKeyState::Unlocked { remaining_seconds: Some(28_320) },
                &["local"],
            ),
            key("deploy-prod", "RSA 3072", SshKeyState::Locked, &["local"]),
        ];
        assert_translated_around(
            "keys table",
            &["work", "deploy-prod", "ED25519", "7h 52"],
            || keys_table(Style::PLAIN, &keys),
        );
        let table = rendered_in(Language::BrazilianPortuguese, || keys_table(Style::PLAIN, &keys));
        assert_eq!(
            table,
            "NOME         TIPO      ESTADO                 CONTROLE  MANTER  ORIGENS\n\
             work         ED25519   desbloqueada 7h 52min  confirm   8h      local\n\
             deploy-prod  RSA 3072  bloqueada              confirm   8h      local\n"
        );
    }

    #[test]
    fn the_audit_log_in_each_language_translates_the_frame_and_not_the_records() {
        assert_translated_around(
            "audit table",
            &["work", "sign", "allowed", "refused", "origin-not-allowed"],
            || audit_table(Style::PLAIN, &records(), &SummerTimeAtSix),
        );
        assert_translated_around("empty audit log", &[], || {
            audit_table(Style::PLAIN, &[], &SummerTimeAtSix)
        });
        let portuguese = rendered_in(Language::BrazilianPortuguese, || {
            audit_table(Style::PLAIN, &records(), &SummerTimeAtSix)
        });
        let header = portuguese.lines().next().unwrap_or_default();
        for title in ["HORA", "RESULTADO", "AÇÃO", "CHAVE", "PARA", "DE", "COMO", "POR"] {
            assert!(
                header.contains(title),
                "(audit header, pt-BR): expected {title:?} | received: {header}"
            );
        }
        assert!(
            portuguese.contains("login tester em [localhost]:2222"),
            "(audit row, pt-BR): expected the purpose and host joined in Portuguese | received:\n{portuguese}"
        );
    }

    #[test]
    fn what_the_agent_missing_says_in_each_language_keeps_the_commands() {
        let control = Endpoint::UnixSocket(PathBuf::from("/run/user/1000/chaveiro/control.sock"));
        let log = Path::new("/home/ana/agent.log");
        assert_translated_around(
            "agent not running",
            &[
                "/run/user/1000/chaveiro/control.sock",
                "/home/ana/agent.log",
                "chaveiro-agent --check",
            ],
            || agent_not_running(System::Linux, &control, log, None),
        );
        let pipe = Endpoint::NamedPipe("chaveiro-ana-agent".into());
        assert_translated_around(
            "ssh setup",
            &["IdentityAgent //./pipe/chaveiro-ana-agent", "git config --global gpg.format ssh"],
            || ssh_setup(Style::PLAIN, &pipe, None),
        );
        assert_translated_around("no keys", &["chaveiro ssh add"], || {
            no_keys_served(&NoKeys::NothingConfigured)
        });
        for (what, why) in [
            ("no keys, failed", NoKeys::Failed(2)),
            ("no keys, locked vault", NoKeys::VaultLocked(None)),
            ("no keys, logged out vault", NoKeys::VaultLoggedOut(None)),
            ("no keys, unavailable vault", NoKeys::VaultUnavailable(None)),
        ] {
            assert_translated_around(what, &["chaveiro"], || no_keys_served(&why));
        }
    }

    #[test]
    fn autostart_in_each_language_names_the_programs() {
        let here = PathBuf::from("/opt/chaveiro/chaveiro-agent");
        let registered = AutostartState::Registered { program: here.clone() };
        assert_translated_around("autostart status", &["/opt/chaveiro/chaveiro-agent"], || {
            autostart_status(&registered, Some(&here))
        });
        assert_translated_around(
            "autostart moved",
            &["/opt/chaveiro/chaveiro-agent", "/usr/bin/chaveiro-agent"],
            || autostart_status(&registered, Some(Path::new("/usr/bin/chaveiro-agent"))),
        );
        let waiting = AutostartState::NeedsApproval { program: here.clone() };
        assert_translated_around("autostart waiting", &["/opt/chaveiro/chaveiro-agent"], || {
            autostart_status(&waiting, Some(&here))
        });
        assert_translated_around("autostart needs approval", &["chaveiro autostart"], || {
            autostart_needs_approval()
        });
        let gone = Path::new("/opt/old/chaveiro-agent");
        assert_translated_around(
            "autostart missing",
            &["/opt/old/chaveiro-agent", "/opt/chaveiro/chaveiro-agent"],
            || autostart_program_missing(gone, Some(&here)),
        );
        assert_translated_around(
            "autostart missing, no agent",
            &["/opt/old/chaveiro-agent"],
            || autostart_program_missing(gone, None),
        );
        assert_translated_around(
            "autostart replaced",
            &["/opt/old/chaveiro-agent", "/opt/chaveiro/chaveiro-agent"],
            || autostart_replaced_missing_program(gone, &here),
        );
        assert_translated_around("autostart enabled", &[], || autostart_enabled(true));
        assert_translated_around("autostart disabled", &[], || autostart_disabled(true));
    }

    fn created_database(key_file: Option<&str>, key_file_created: bool) -> KeepassCreated {
        KeepassCreated {
            path: "C:\\Users\\ana\\vault.kdbx".into(),
            key_file: key_file.map(str::to_owned),
            key_file_created,
            key_derivation: "Argon2id".into(),
        }
    }

    /// Regression: beside an existing vault it printed a second `[vault]` table, which the
    /// configuration refuses.
    #[test]
    fn a_new_database_beside_a_vault_gets_a_table_of_its_own() {
        let text = keepass_created_beside(&created_database(None, false), "vault-2");
        assert!(
            text.ends_with(
                "[vaults.vault-2]\nkind = \"keepass\"\npath = \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\n"
            ) && !text.contains("[vault]\n"),
            "(second vault): expected a named table and no [vault] one | received:\n{text}"
        );
        assert_translated_around("keepass created beside", &["vault.kdbx", "vault-2"], || {
            keepass_created_beside(&created_database(None, false), "vault-2")
        });
    }

    #[test]
    fn a_new_database_prints_the_configuration_that_serves_it() {
        assert_eq!(
            keepass_created(&created_database(Some("C:\\Users\\ana\\vault.keyx"), true)),
            "Created the KeePass database C:\\Users\\ana\\vault.kdbx (Argon2id).\nMade the key \
             file C:\\Users\\ana\\vault.keyx. Keep a copy somewhere safe: without it the \
             database does not open.\nFor the agent to serve it, put these lines in the \
             configuration and restart the agent:\n[vault]\nkind = \"keepass\"\npath = \
             \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\nkey_file = \"C:\\\\Users\\\\ana\\\\vault.keyx\"\n"
        );
        let without_key_file = keepass_created(&created_database(None, false));
        assert!(
            without_key_file.ends_with("path = \"C:\\\\Users\\\\ana\\\\vault.kdbx\"\n")
                && !without_key_file.contains("key_file"),
            "(no key file): expected a path line and no key_file | received:\n{without_key_file}"
        );
        assert_translated_around("keepass created", &["vault.kdbx", "vault.keyx"], || {
            keepass_created(&created_database(Some("/home/ana/vault.keyx"), true))
        });
    }

    fn sample_keepass_settings() -> KeepassSettings {
        KeepassSettings {
            path: "/home/ana/vault.kdbx".into(),
            format: "KDBX 4.0".into(),
            name: "Home".into(),
            description: String::new(),
            cipher: "aes256".into(),
            compression: "gzip".into(),
            key_derivation: "Argon2id, 64 MiB, 10 passes, 2 lanes".into(),
            kdf: "argon2id".into(),
            kdf_memory_kib: Some(64 * 1024),
            kdf_iterations: Some(10),
            kdf_parallelism: Some(2),
            kdf_rounds: None,
            recycle_bin: true,
            recycle_bin_group: Some("Recycle Bin".into()),
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
        }
    }

    #[test]
    fn the_settings_are_listed_one_per_line_with_the_limits_in_words() {
        let shown = keepass_settings(&sample_keepass_settings());
        assert_eq!(
            shown,
            "Database:       /home/ana/vault.kdbx\nFormat:         KDBX 4.0\nName:           \
             Home\nDescription:    \nCipher:         aes256\nCompression:    gzip\nKey \
             derivation: Argon2id, 64 MiB, 10 passes, 2 lanes\nRecycle bin:    on, in \
             Recycle Bin\nVersions kept:  10\nHistory size:   6 MiB\n"
        );
        let unlimited = KeepassSettings {
            recycle_bin: false,
            history_max_items: -1,
            history_max_size: -1,
            ..sample_keepass_settings()
        };
        let shown = keepass_settings(&unlimited);
        assert!(shown.contains("Recycle bin:    off\n"), "{shown}");
        assert!(shown.contains("Versions kept:  no limit\n"), "{shown}");
        assert!(shown.contains("History size:   no limit\n"), "{shown}");
        let odd = KeepassSettings { history_max_size: 1500, ..sample_keepass_settings() };
        assert!(keepass_settings(&odd).contains("History size:   1500 B\n"));
    }

    #[test]
    fn a_changed_setting_is_named_and_a_lower_history_limit_warns() {
        let answer = KeepassSettingsChanged {
            changed: vec!["cipher".into(), "history-max-items".into()],
            settings: sample_keepass_settings(),
            prunes_history: true,
            sync_problem: None,
        };
        let text = keepass_settings_changed(&answer, None);
        assert!(
            text.starts_with("Changed cipher, history-max-items of /home/ana/vault.kdbx.\n"),
            "{text}"
        );
        assert!(text.contains("deletes the older versions of an item the next time"), "{text}");
        let quiet = KeepassSettingsChanged { prunes_history: false, ..answer };
        assert!(!keepass_settings_changed(&quiet, None).contains("deletes the older"));
    }

    #[test]
    fn a_new_bin_group_says_what_the_old_bin_holds_stays_and_other_changes_say_nothing_of_it() {
        let answer = KeepassSettingsChanged {
            changed: vec!["recycle-bin-group".into()],
            settings: KeepassSettings {
                recycle_bin_group: Some("Archive/Bin".into()),
                ..sample_keepass_settings()
            },
            prunes_history: false,
            sync_problem: None,
        };

        let text = keepass_settings_changed(&answer, None);

        assert!(text.contains("Recycle bin:    on, in Archive/Bin\n"), "{text}");
        assert!(
            text.contains("What the old recycle bin held stays in its folder"),
            "(new bin group): expected the old bin's contents said to stay | received: {text}"
        );
        let other = KeepassSettingsChanged { changed: vec!["cipher".into()], ..answer };
        assert!(!keepass_settings_changed(&other, None).contains("old recycle bin"));
    }

    #[test]
    fn a_changed_key_says_what_the_configuration_and_quick_unlock_need() {
        let changed = KeepassKeyChanged {
            path: "/home/ana/vault.kdbx".into(),
            password_changed: true,
            key_file: Some("/home/ana/new.keyx".into()),
            key_file_changed: true,
            key_file_created: false,
            quick_unlock_turned_off: true,
            vault_locked: true,
            old_copies: Some("/state/copies".into()),
        };
        assert_eq!(
            keepass_key_changed(&changed, None),
            "Changed the master password of /home/ana/vault.kdbx.\nIt also opens with the key \
             file /home/ana/new.keyx.\nSet key_file = \"/home/ana/new.keyx\" in the \
             configuration, in the table of this database, before the agent next starts: it opens the database with the \
             old key file until then.\nQuick unlock is off: it held the old key. `chaveiro \
             vault quick-unlock enable` turns it on again.\nThe vault is locked: `chaveiro \
             vault unlock` opens it with the new key.\nThe copies of the database from before \
             still open with the old key. Delete them if somebody else may have it: \
             /state/copies\n"
        );
        let removed = KeepassKeyChanged {
            password_changed: false,
            key_file: None,
            quick_unlock_turned_off: false,
            vault_locked: false,
            old_copies: None,
            ..changed.clone()
        };
        assert_eq!(
            keepass_key_changed(&removed, None),
            "Changed the key file of /home/ana/vault.kdbx; the master password stays.\nIt opens \
             without a key file now.\nRemove key_file from the table of this database in the configuration before \
             the agent next starts.\n"
        );
        let password_only = KeepassKeyChanged {
            key_file: Some("/home/ana/new.keyx".into()),
            key_file_changed: false,
            password_changed: true,
            ..removed.clone()
        };
        let text = keepass_key_changed(&password_only, None);
        assert!(
            !text.contains("key_file") && !text.contains("Quick unlock"),
            "(password only): expected no configuration advice | received:\n{text}"
        );
        assert_translated_around(
            "keepass key changed",
            &["vault.kdbx", "new.keyx", "copies"],
            || keepass_key_changed(&changed, None),
        );
    }

    #[test]
    fn a_toml_string_escapes_quotes_backslashes_and_controls() {
        assert_eq!(toml_string("C:\\a \"b\"\n"), "\"C:\\\\a \\\"b\\\"\\u000A\"");
    }

    #[test]
    fn json_output_is_the_same_in_each_language() {
        let with_vault =
            DaemonStatus { vault: Some(sample_vault(VaultState::Unlocked)), ..sample_status() };
        let rendered = |language| {
            rendered_in(language, || {
                let status = serde_json::to_string_pretty(&with_vault).unwrap_or_default();
                let log = audit_json_lines(&records());
                format!("{status}\n{log}")
            })
        };
        let english = rendered(Language::English);
        assert!(english.contains("\"version\": \"0.1.0\""), "received:\n{english}");
        for language in Language::ALL {
            assert_eq!(
                rendered(language),
                english,
                "(json, {tag}): expected the English bytes | received different",
                tag = language.tag()
            );
        }
    }

    #[test]
    fn a_made_folder_and_one_deleted_with_its_items_kept_are_said_apart() {
        let answer = |items_kept| VaultFolderWritten {
            folder: "Mail".into(),
            now_at: None,
            items: 1,
            deleted_for_good: false,
            items_kept,
            sync_problem: None,
        };

        assert_eq!(
            vault_folder_written(FolderChange::Created, &answer(false), None),
            "Made the folder Mail.\n"
        );
        assert_eq!(
            vault_folder_written(FolderChange::Removed, &answer(true), None),
            "Deleted the folder Mail; its 1 item is kept, in no folder.\n"
        );
    }

    #[test]
    fn an_import_report_counts_what_it_creates_and_names_what_it_leaves_behind() {
        let mut report = VaultImportReport {
            vault: "home".into(),
            counts: TransferCounts { logins: 2, duplicates: 1, ..TransferCounts::default() },
            folders: Vec::new(),
            duplicates: vec!["Mail".into()],
            left_out: vec![chaveiro_proto::VaultTransferOmission {
                what: TransferLoss::Passkeys,
                count: 3,
                names: vec!["GitHub".into()],
            }],
            imported: false,
            needs_password: false,
            sync_problem: None,
        };

        let preview = vault_import(&report, None);
        report.imported = true;
        let done = vault_import(&report, None);

        assert_eq!(
            preview,
            "Vault home: an import would add:\n  logins: 2\n\
             Left out, as the vault has them already (1): Mail. --duplicates adds them as well.\n\
             Not carried, passkeys (3): GitHub, and 2 more\n"
        );
        assert!(done.starts_with("Imported 2 items into the vault home.\n"), "{done}");
    }
}

#[cfg(test)]
mod sign_session_tests {
    use super::*;

    #[test]
    fn status_lists_the_sessions_in_force_and_nothing_without_one() {
        let session = SignSessionStatus {
            key: "git".into(),
            origin: "wsl".into(),
            namespace: "git".into(),
            program: "bash\u{1b}[31m".into(),
            pid: 42,
            remaining_seconds: 3000,
        };
        let listed = sessions_section(Style::PLAIN, &[session]);
        assert!(listed.contains("git: \"git\" files for bash"), "received: {listed:?}");
        assert!(!listed.contains('\u{1b}'), "(program name): expected no escape | {listed:?}");
        assert_eq!(sessions_section(Style::PLAIN, &[]), "");
    }
}
