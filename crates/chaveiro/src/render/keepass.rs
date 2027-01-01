// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault keepass`: a database made, its settings and its key.

use std::fmt::Write as _;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_proto::{KeepassCreated, KeepassKeyChanged, KeepassSettings, KeepassSettingsChanged};

use super::{in_vault, push_sync_problem};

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

#[cfg(test)]
mod tests;
