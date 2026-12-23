// SPDX-License-Identifier: GPL-3.0-or-later

//! A change to the settings outside the keys, written into the text of the configuration
//! file: what the window's Settings page sends.
//!
//! As for a policy edit ([`crate::config_edit`]), the file is the user's: comments, order,
//! blank lines, quoting and line endings stay. Only the values that change are replaced,
//! each keeping the comment beside it; a setting the table did not write yet is added at its
//! end, and one set back to its default is removed. A value equal to the default is written
//! when it is sent as a value: the default of `[update] channel` depends on the version, and
//! a channel the user chose stays. `[agent]`, `[window]` and `[update]` are added at the end
//! of the file when the file has none; a vault's table must exist already.
//!
//! Only the settings in [`EDITABLE_SETTINGS`] can be changed this way. The rest, such as a
//! vault's server or path and the `prompter`, take a restart or an approval of their own and
//! are changed in the file. The result is validated by
//! [`Config::from_str`](std::str::FromStr::from_str), the parser the agent loads the file
//! with, so a value the file would refuse is refused here too. Whether
//! the change loosens anything is not decided here: the agent compares the result with the
//! configuration in force, as for a reload.

use std::fmt;

use toml_edit::{Array, DocumentMut, Item, Table, TableLike, Value};

use crate::config::{Config, ConfigErrors};
use crate::config_edit::{parse_document, with_line_endings_of};

/// Each setting this module writes, by the key its table gives it, with the kind of value it
/// takes. A vault's settings are the same in `[vault]` and in each `[vaults.<name>]`.
pub const EDITABLE_SETTINGS: [(&str, SettingKind); 19] = [
    ("agent.prompt_timeout", SettingKind::Text),
    ("agent.burst", SettingKind::Text),
    ("agent.language", SettingKind::Text),
    ("agent.allow_screen_capture", SettingKind::Flag),
    ("window.tray", SettingKind::Flag),
    ("window.start_in_tray", SettingKind::Flag),
    ("window.shortcut", SettingKind::Text),
    ("window.auto_type", SettingKind::Flag),
    ("update.check", SettingKind::Flag),
    ("update.channel", SettingKind::Text),
    ("update.install", SettingKind::Text),
    ("vault.lock_after", SettingKind::Text),
    ("vault.relock_on", SettingKind::Events),
    ("vault.cli_gate", SettingKind::Text),
    ("vault.clipboard_clear", SettingKind::Text),
    ("vault.sync_interval", SettingKind::Text),
    ("vault.quick_unlock_max_age", SettingKind::Text),
    ("vault.quick_unlock_after_restart", SettingKind::Flag),
    ("vault.quick_unlock_login_password", SettingKind::Flag),
];

/// The kind of value a setting takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingKind {
    /// A string: a duration, a gate, a language.
    Text,
    /// `true` or `false`.
    Flag,
    /// A list of session events.
    Events,
}

impl fmt::Display for SettingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Text => "a string",
            Self::Flag => "true or false",
            Self::Events => "a list of events",
        })
    }
}

/// The new value of a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingValue {
    /// A string, as the file writes it: `15m`, `never`, `confirm`, `pt-BR`.
    Text(String),
    /// A flag.
    Flag(bool),
    /// A list, such as the events of `relock_on`. Empty is `[]`, not the default.
    Events(Vec<String>),
    /// The setting leaves the file and takes its default.
    Default,
}

impl SettingValue {
    const fn kind(&self) -> Option<SettingKind> {
        match self {
            Self::Text(_) => Some(SettingKind::Text),
            Self::Flag(_) => Some(SettingKind::Flag),
            Self::Events(_) => Some(SettingKind::Events),
            Self::Default => None,
        }
    }
}

/// One setting to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingEdit {
    /// The setting as the file names it, table first: `agent.burst`, `vault.lock_after`,
    /// `vaults.work.relock_on`.
    pub setting: String,
    /// Its new value.
    pub value: SettingValue,
}

/// The rewritten file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsRewrite {
    /// The new text of the file.
    pub text: String,
    /// The configuration it reads as.
    pub config: Config,
}

/// Why the settings could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsEditError {
    /// The file as it is does not load.
    InvalidBefore(ConfigErrors),
    /// The setting is not one this edit may change.
    NotEditable(String),
    /// The value is of another kind than the setting takes.
    WrongKind {
        /// The setting.
        setting: String,
        /// What it takes.
        expected: SettingKind,
    },
    /// The vault table the setting names is not in the file.
    NoSuchVault(String),
    /// A first vault was asked for and the file already names one.
    VaultAlreadyNamed,
    /// The file would not load with the new values.
    InvalidAfter(ConfigErrors),
}

impl fmt::Display for SettingsEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBefore(errors) => write!(
                f,
                "(config): expected a configuration that loads before the edit | received: \
                 {errors}"
            ),
            Self::NotEditable(setting) => write!(
                f,
                "({setting}): expected a setting the window may change, one of {} | received: \
                 another; change it in the file",
                EDITABLE_SETTINGS.map(|(name, _)| name).join(", ")
            ),
            Self::WrongKind { setting, expected } => {
                write!(f, "({setting}): expected {expected} | received: another kind of value")
            }
            Self::NoSuchVault(table) => write!(
                f,
                "({table}): expected a vault table of the file | received: none by that name"
            ),
            Self::VaultAlreadyNamed => f.write_str(
                "(vault): expected a configuration without a vault | received: one that names \
                 a vault; change it in the file",
            ),
            Self::InvalidAfter(errors) => write!(f, "{errors}"),
        }
    }
}

impl std::error::Error for SettingsEditError {}

/// Where a setting lives: its table and its key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Address {
    /// `agent`, `window`, `update`, `vault` or `vaults.<name>`.
    table: String,
    key: String,
    kind: SettingKind,
}

impl Address {
    /// The address of `setting`, when it is one [`EDITABLE_SETTINGS`] lists.
    fn of(setting: &str) -> Option<Self> {
        // The key has no dot; a vault's name may.
        let (table, key) = setting.rsplit_once('.')?;
        let generic = if table == "vault" || table.starts_with("vaults.") {
            format!("vault.{key}")
        } else {
            setting.to_owned()
        };
        let (_, kind) = EDITABLE_SETTINGS.iter().find(|(name, _)| *name == generic)?;
        let vault_name = table.strip_prefix("vaults.");
        if vault_name.is_some_and(str::is_empty) {
            return None;
        }
        Some(Self { table: table.to_owned(), key: key.to_owned(), kind: *kind })
    }

    const fn is_vault(&self) -> bool {
        !matches!(self.table.as_bytes(), b"agent" | b"window" | b"update")
    }
}

/// The source of the first vault of a file: what the window's setup form and `vault keepass
/// create --save` add as `[vault]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstVault {
    /// An account on a server that speaks the Bitwarden client API.
    Bitwarden {
        /// The server's address.
        server: String,
        /// The account, when the file should name it.
        email: Option<String>,
    },
    /// A KeePass database.
    Keepass {
        /// The database, absolute or under `~/`.
        path: String,
        /// The key file it also needs.
        key_file: Option<String>,
    },
}

/// Adds `[vault]` for `vault` at the end of `text`, which names no vault yet. The rest of the
/// file stays as it is.
///
/// # Errors
///
/// [`SettingsEditError::VaultAlreadyNamed`] when the file names a vault, else the errors of
/// [`rewrite_settings`]: the result is validated by the parser the agent loads it with.
pub fn add_first_vault(
    text: &str,
    vault: &FirstVault,
) -> Result<SettingsRewrite, SettingsEditError> {
    let before: Config = text.parse().map_err(SettingsEditError::InvalidBefore)?;
    if !before.vaults.is_empty() {
        return Err(SettingsEditError::VaultAlreadyNamed);
    }
    let mut table = Table::new();
    let mut set = |key: &str, value: &str| {
        table.insert(key, Item::Value(Value::from(value)));
    };
    match vault {
        FirstVault::Bitwarden { server, email } => {
            set("server", server);
            if let Some(email) = email {
                set("email", email);
            }
        }
        FirstVault::Keepass { path, key_file } => {
            set("kind", "keepass");
            set("path", path);
            if let Some(key_file) = key_file {
                set("key_file", key_file);
            }
        }
    }
    let mut added = DocumentMut::new();
    added.insert("vault", Item::Table(table));
    // Appended as text: inserted into the file's own document, the table would come before
    // the comments that close the file, all of them in a file that holds nothing else.
    let mut whole = text.to_owned();
    if !whole.is_empty() {
        if !whole.ends_with('\n') {
            whole.push('\n');
        }
        whole.push('\n');
    }
    whole.push_str(&added.to_string());
    let rewritten = with_line_endings_of(text, &whole);
    let config: Config = rewritten.parse().map_err(SettingsEditError::InvalidAfter)?;
    Ok(SettingsRewrite { text: rewritten, config })
}

/// Rewrites `text` so that each setting of `edits` takes its value. Later edits of the same
/// setting win.
///
/// # Errors
///
/// See [`SettingsEditError`]. Nothing is half-done: the text is returned only when it loads.
pub fn rewrite_settings(
    text: &str,
    edits: &[SettingEdit],
) -> Result<SettingsRewrite, SettingsEditError> {
    let before: Config = text.parse().map_err(SettingsEditError::InvalidBefore)?;
    let mut document = parse_document(text).map_err(SettingsEditError::InvalidBefore)?;
    for edit in edits {
        let address = Address::of(&edit.setting)
            .ok_or_else(|| SettingsEditError::NotEditable(edit.setting.clone()))?;
        if edit.value.kind().is_some_and(|kind| kind != address.kind) {
            return Err(SettingsEditError::WrongKind {
                setting: edit.setting.clone(),
                expected: address.kind,
            });
        }
        if address.is_vault() && !before.vaults.iter().any(|vault| vault.table == address.table) {
            return Err(SettingsEditError::NoSuchVault(address.table));
        }
        let table = table_of(&mut document, &address.table)
            .ok_or_else(|| SettingsEditError::NoSuchVault(address.table.clone()))?;
        write_value(table, &address.key, &edit.value);
    }
    let rewritten = with_line_endings_of(text, &document.to_string());
    let config: Config = rewritten.parse().map_err(SettingsEditError::InvalidAfter)?;
    Ok(SettingsRewrite { text: rewritten, config })
}

/// Whether `text` writes `setting` (`update.channel`) itself instead of leaving it to its
/// default. A file that does not parse writes nothing.
#[must_use]
pub fn file_names_setting(text: &str, setting: &str) -> bool {
    let Some((table, key)) = setting.rsplit_once('.') else { return false };
    let Ok(document) = parse_document(text) else { return false };
    let mut table_like: Option<&dyn TableLike> = Some(document.as_table());
    for part in table.splitn(2, '.') {
        table_like = table_like.and_then(|parent| parent.get(part)).and_then(Item::as_table_like);
    }
    table_like.is_some_and(|table| table.contains_key(key))
}

/// The table `path` names, however the file writes it. `[agent]`, `[window]` and `[update]`
/// are added when missing; a vault's table is never made here.
fn table_of<'d>(document: &'d mut DocumentMut, path: &str) -> Option<&'d mut dyn TableLike> {
    if let Some(name) = path.strip_prefix("vaults.") {
        let vaults = document.get_mut("vaults")?.as_table_like_mut()?;
        return vaults.get_mut(name)?.as_table_like_mut();
    }
    if path == "vault" {
        return document.get_mut("vault")?.as_table_like_mut();
    }
    if document.get(path).is_none() {
        document.insert(path, Item::Table(Table::new()));
    }
    document.get_mut(path)?.as_table_like_mut()
}

/// Sets `key` of `table` to `value`. A value already there is replaced in place and keeps
/// the whitespace and comment around it; [`SettingValue::Default`] removes it.
fn write_value(table: &mut dyn TableLike, key: &str, value: &SettingValue) {
    let mut new = match value {
        SettingValue::Text(text) => Value::from(text.as_str()),
        SettingValue::Flag(flag) => Value::from(*flag),
        SettingValue::Events(events) => {
            Value::Array(events.iter().map(String::as_str).collect::<Array>())
        }
        SettingValue::Default => {
            table.remove(key);
            return;
        }
    };
    match table.get_mut(key).and_then(Item::as_value_mut) {
        Some(old) => {
            *new.decor_mut() = old.decor().clone();
            *old = new;
        }
        None => {
            table.insert(key, Item::Value(new));
        }
    }
}

#[cfg(test)]
mod tests;
