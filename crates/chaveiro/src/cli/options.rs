// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the value of an option, and the options of `vault import`, `vault export`,
//! `vault move` and `vault keepass`.

use chaveiro_proto::{
    KeepassSettingsChanges, VaultExportFormat, VaultImportColumn, VaultImportFormat,
    VaultMergeKeep, VaultMergePick,
};

use super::Command;
use crate::command_table::command_words;

pub(super) fn option_misplaced(option: &str, belongs_to: &str, words: &[String]) -> String {
    let (command, _) = command_words(words);
    let command = if command.is_empty() { "an unknown command" } else { command.as_str() };
    format!("({option}): expected it with {belongs_to} | received: it with {command}")
}

/// The value after `option`.
pub(super) fn option_value(
    parser: &mut lexopt::Parser,
    option: &str,
    what: &str,
) -> Result<String, String> {
    let value = parser
        .value()
        .map_err(|_| format!("({option}): expected {what} after it | received: nothing"))?;
    value.into_string().map_err(|value| {
        format!("({option}): expected text | received: {value:?}, which is not UTF-8")
    })
}

/// The options of `vault import` and `vault export`.
#[derive(Debug, Default)]
pub(super) struct TransferOptions {
    pub(super) format: Option<String>,
    pub(super) columns: Vec<VaultImportColumn>,
    pub(super) duplicates: bool,
    pub(super) dry_run: bool,
    pub(super) unencrypted: bool,
}

impl TransferOptions {
    /// Each option given and the commands it goes with.
    pub(super) fn given(&self) -> impl Iterator<Item = (&'static str, &'static str)> {
        [
            (self.format.is_some(), "--format", "vault import or vault export"),
            (!self.columns.is_empty(), "--column", "vault import"),
            (self.duplicates, "--duplicates", "vault import"),
            (self.dry_run, "--dry-run", "vault import"),
            (self.unencrypted, "--unencrypted", "vault export"),
        ]
        .into_iter()
        .filter_map(|(given, option, commands)| given.then_some((option, commands)))
    }

    /// Refuses the first option given that does not go with `command`.
    fn refuse_others(&self, command: &str) -> Result<(), String> {
        match self.given().find(|(_, commands)| !commands.contains(command)) {
            Some((option, commands)) => Err(format!(
                "({option}): expected it with {commands} | received: it with {command}"
            )),
            None => Ok(()),
        }
    }

    /// The command that exports to `file` as these options say.
    pub(super) fn into_export(self, file: &str) -> Result<Command, String> {
        self.refuse_others("vault export")?;
        let format = match (self.format.as_deref(), extension_of(file).as_deref()) {
            (Some("bitwarden-json"), _) | (None, Some("json")) => VaultExportFormat::BitwardenJson,
            (Some("keepass"), _) | (None, Some("kdbx")) => VaultExportFormat::Keepass,
            (Some(other), _) => {
                return Err(format!(
                    "(--format): expected bitwarden-json | keepass | received: {other:?}"
                ));
            }
            (None, _) => {
                return Err(format!(
                    "(vault export {file}): expected a .json or .kdbx file, or --format | \
                     received: neither"
                ));
            }
        };
        if self.unencrypted && format != VaultExportFormat::BitwardenJson {
            return Err("(--unencrypted): expected it with a Bitwarden JSON export | received: \
                        a KeePass database, which is always encrypted"
                .to_owned());
        }
        Ok(Command::VaultExport { file: file.to_owned(), format, unencrypted: self.unencrypted })
    }

    /// The command that imports `file` as these options say.
    pub(super) fn into_import(self, file: &str) -> Result<Command, String> {
        self.refuse_others("vault import")?;
        let extension = extension_of(file);
        let format = match (self.format.as_deref(), extension.as_deref()) {
            (Some("bitwarden-json"), _) | (None, Some("json")) => VaultImportFormat::BitwardenJson,
            (Some("csv"), _) | (None, Some("csv")) => VaultImportFormat::Csv,
            (Some(other), _) => {
                return Err(format!(
                    "(--format): expected bitwarden-json | csv | received: {other:?}"
                ));
            }
            (None, _) => {
                return Err(format!(
                    "(vault import {file}): expected a .json or .csv file, or --format | \
                     received: neither"
                ));
            }
        };
        if format != VaultImportFormat::Csv && !self.columns.is_empty() {
            return Err("(--column): expected it with a CSV file | received: a Bitwarden \
                        JSON export"
                .to_owned());
        }
        Ok(Command::VaultImport {
            file: file.to_owned(),
            format,
            columns: self.columns,
            duplicates: self.duplicates,
            dry_run: self.dry_run,
        })
    }
}

/// The extension of `file`, lowercased.
fn extension_of(file: &str) -> Option<String> {
    std::path::Path::new(file).extension()?.to_str().map(str::to_ascii_lowercase)
}

/// `field=header` as `--column` takes it.
pub(super) fn parse_column(text: &str) -> Result<VaultImportColumn, String> {
    match text.split_once('=') {
        Some((field, header)) if !field.is_empty() && !header.is_empty() => {
            Ok(VaultImportColumn { field: field.to_owned(), header: header.to_owned() })
        }
        _ => Err(format!(
            "(--column): expected field=header, such as name=Title | received: {text:?}"
        )),
    }
}

/// What `--keep field=source|target|both` says: the field, as the agent names it (`password`,
/// `notes`, `field:<name>`...), and which value stays. The split is at the last `=`, so a
/// field name may hold one.
pub(super) fn parse_keep(text: &str) -> Result<VaultMergePick, String> {
    let Some((field, word)) = text.rsplit_once('=') else {
        return Err(format!(
            "(--keep): expected field=source, field=target or field=both | received: {text:?}"
        ));
    };
    let keep = match word {
        "source" => VaultMergeKeep::Source,
        "target" => VaultMergeKeep::Target,
        "both" => VaultMergeKeep::Both,
        _ => {
            return Err(format!(
                "(--keep {field}): expected source, target or both after the = | received: \
                 {word:?}"
            ));
        }
    };
    if field.is_empty() {
        return Err(format!(
            "(--keep): expected a field name before the =, such as password | received: {text:?}"
        ));
    }
    Ok(VaultMergePick { field: field.to_owned(), keep })
}

/// The options `vault keepass settings` takes besides `--name`, which it shares with
/// `vault edit`.
const SETTINGS_OPTIONS: [&str; 13] = [
    "--description",
    "--cipher",
    "--compression",
    "--kdf",
    "--kdf-memory",
    "--kdf-iterations",
    "--kdf-parallelism",
    "--kdf-rounds",
    "--kdf-defaults",
    "--recycle-bin",
    "--recycle-bin-group",
    "--history-max-items",
    "--history-max-size",
];

/// The settings options, as given. The values are checked against their ranges by the
/// agent, which names the range; here a word that is no number or no choice is refused.
#[derive(Default)]
pub(super) struct SettingsOptions {
    /// Each option given, by name, to say which one a command does not take.
    pub(super) given: Vec<&'static str>,
    pub(super) changes: KeepassSettingsChanges,
}

impl SettingsOptions {
    /// The option `--<long>` among these.
    pub(super) fn named(long: &str) -> Option<&'static str> {
        SETTINGS_OPTIONS.iter().find(|option| option.strip_prefix("--") == Some(long)).copied()
    }

    /// Takes option `name`, one of [`SettingsOptions::named`], and its value from `parser`.
    pub(super) fn take(
        &mut self,
        name: &'static str,
        parser: &mut lexopt::Parser,
    ) -> Result<(), String> {
        self.given.push(name);
        let changes = &mut self.changes;
        match name {
            "--description" => changes.description = Some(option_value(parser, name, "a text")?),
            "--cipher" => changes.cipher = Some(option_value(parser, name, "a cipher")?),
            "--compression" => {
                changes.compression = Some(option_value(parser, name, "gzip or none")?);
            }
            "--kdf" => changes.kdf = Some(option_value(parser, name, "a function")?),
            "--kdf-memory" => {
                changes.kdf_memory_kib = Some(memory_option(parser, name)?);
            }
            "--kdf-iterations" => {
                changes.kdf_iterations = Some(number_option(parser, name, "a number of passes")?);
            }
            "--kdf-parallelism" => {
                changes.kdf_parallelism = Some(
                    u32::try_from(number_option(parser, name, "a number of lanes")?)
                        .unwrap_or(u32::MAX),
                );
            }
            "--kdf-rounds" => {
                changes.kdf_rounds = Some(number_option(parser, name, "a number of rounds")?);
            }
            "--kdf-defaults" => changes.kdf_defaults = true,
            "--recycle-bin" => {
                let word = option_value(parser, name, "on or off")?;
                changes.recycle_bin = Some(match word.as_str() {
                    "on" => true,
                    "off" => false,
                    other => {
                        return Err(format!("({name}): expected on | off | received: {other:?}"));
                    }
                });
            }
            "--recycle-bin-group" => {
                changes.recycle_bin_group = Some(option_value(parser, name, "a folder path")?);
            }
            "--history-max-items" => {
                changes.history_max_items = Some(limit_option(parser, name, 1)?);
            }
            // The size is given in MiB and travels in bytes, as the file holds it.
            _ => changes.history_max_size = Some(limit_option(parser, name, 1024 * 1024)?),
        }
        Ok(())
    }
}

/// The value of a number option, whole and not negative.
fn number_option(parser: &mut lexopt::Parser, option: &str, what: &str) -> Result<u64, String> {
    let text = option_value(parser, option, what)?;
    text.parse().map_err(|_| format!("({option}): expected {what} | received: {text:?}"))
}

/// The value of `--kdf-memory`, in KiB: a number of MiB (`64`), or of KiB with a suffix
/// (`1536KiB`), so that a size the file holds in KiB, which `vault keepass settings` prints
/// as it is, can be given back without rounding.
fn memory_option(parser: &mut lexopt::Parser, option: &str) -> Result<u64, String> {
    let text = option_value(parser, option, "a size in MiB, or in KiB with a KiB suffix")?;
    let (digits, unit) = match text.strip_suffix("KiB") {
        Some(digits) => (digits, 1),
        None => (text.strip_suffix("MiB").unwrap_or(&text), 1024),
    };
    digits.parse::<u64>().ok().and_then(|size| size.checked_mul(unit)).ok_or_else(|| {
        format!(
            "({option}): expected a size in MiB, or in KiB with a KiB suffix | received: {text:?}"
        )
    })
}

/// The value of a history limit option: a count (times `unit`) or `none` for no limit, which
/// the file holds as -1.
fn limit_option(parser: &mut lexopt::Parser, option: &str, unit: i64) -> Result<i64, String> {
    let text = option_value(parser, option, "a number or none")?;
    if text == "none" {
        return Ok(-1);
    }
    text.parse::<i64>()
        .ok()
        .filter(|count| *count >= 0)
        .and_then(|count| count.checked_mul(unit))
        .ok_or_else(|| format!("({option}): expected a number from 0 or none | received: {text:?}"))
}

/// `vault keepass change-key` with its options: a key file or none, and whether the
/// password stays. Keeping the password and the key file both would change nothing.
pub(super) fn keepass_change_key(
    key_file: Option<String>,
    remove_key_file: bool,
    keep_password: bool,
) -> Result<Command, String> {
    if key_file.is_some() && remove_key_file {
        return Err("(--key-file, --no-key-file): expected one of them | received: both".to_owned());
    }
    if keep_password && key_file.is_none() && !remove_key_file {
        return Err("(--keep-password): expected --key-file <file> or --no-key-file with it, a \
                    key that changes | received: neither"
            .to_owned());
    }
    Ok(Command::VaultKeepassChangeKey { key_file, remove_key_file, keep_password })
}

#[cfg(test)]
mod tests;
