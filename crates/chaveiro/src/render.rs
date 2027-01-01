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

mod audit_log;
mod autostart;
mod keepass;
mod setup;
mod ssh_keys;
mod status;
#[cfg(test)]
mod test_support;
mod transfer;
mod vault_access;
mod vault_read;
mod vault_write;

use std::fmt::Write as _;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_proto::{SHORT_ITEM_ID_LENGTH, local_time_words, utc_time_words};

pub use crate::duration::human_duration;

pub use audit_log::{audit_chain_report, audit_json_lines, audit_table};
pub use autostart::{
    autostart_disable_beyond_reach, autostart_disabled, autostart_enable_beyond_reach,
    autostart_enabled, autostart_enabled_at_next_login, autostart_needs_approval,
    autostart_program_missing, autostart_replaced_missing_program, autostart_status,
    autostart_status_beyond_reach,
};
pub use keepass::{
    keepass_created, keepass_created_and_saved, keepass_created_beside, keepass_key_changed,
    keepass_settings, keepass_settings_changed,
};
pub use setup::{agent_not_running, endpoint_variable, ssh_setup, ssh_setup_notes, wsl_steps};
pub use ssh_keys::{
    NoKeys, enclave_key_created, enclave_key_deleted, file_key_added, file_key_removed,
    file_key_written, keys_table, locked, no_keys_served, public_keys, ssh_key_created,
    ssh_unlocked, tpm_key_created, tpm_key_deleted, tpm_key_entry_removed,
};
pub use status::{reloaded, status, window_opened, wsl_refusals_section};
pub(crate) use transfer::{transfer_count_lines, transfer_loss_words};
pub use transfer::{vault_exported, vault_import, vault_imported, vault_moved};
pub use vault_access::{
    browser_profiles, browser_revoked, quick_unlock_disabled, quick_unlock_enabled,
    quick_unlock_status, vault_locked, vault_logged_in, vault_logged_out, vault_sources_approved,
    vault_status, vault_synced, vault_unlocked,
};
pub use vault_read::{trashed_items, vault_folders, vault_history, vault_items};
pub use vault_write::{
    FolderChange, HistoryChange, Written, vault_folder_written, vault_history_written,
    vault_trash_emptied, vault_written,
};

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

/// `seconds` since the Unix epoch as a time of day here, or in UTC when the system does not
/// say how far here is from it.
fn seconds_words(seconds: u64, offsets: &dyn UtcOffsets) -> String {
    match offsets.utc_offset_at(seconds) {
        Some(offset) => local_time_words(seconds, offset),
        None => utc_time_words(seconds),
    }
}

#[cfg(test)]
mod tests;
