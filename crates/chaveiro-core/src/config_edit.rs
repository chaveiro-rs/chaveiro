// SPDX-License-Identifier: GPL-3.0-or-later

//! A policy edit written into the text of the configuration file.
//!
//! The file is the user's: comments, order, blank lines, quoting and line endings stay as
//! they are. Only the values of the settings that change are replaced, each keeping the
//! comment beside it; a setting the entry did not write yet is added at the end of the
//! entry. A vault key without an entry gets a new `[keys.<name>]` table at the end of the
//! file, selected by `item_id`.
//!
//! The result is validated by [`Config::from_str`], the parser the agent loads the file
//! with, and the policy it gives the key has to be the one asked for. A vault key's entry
//! can only tighten what the item carries ([`KeyPolicy::tightened_by`]), so an edit that
//! asks for more than the item allows is refused before anything is written.

use std::fmt;
use std::str::FromStr;

use toml_edit::{Array, DocumentMut, Item, TableLike, Value};

use crate::config::{Config, ConfigErrors, KeySource, VaultKeySelector};
use crate::policy::{KeyPolicy, format_sign_session};
use crate::policy_change::{PolicyChange, PolicySetting, policy_changes};

/// The key an edit is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditedKey<'a> {
    /// A key file or a security key: its `[keys.<name>]` entry.
    File {
        /// The entry's name.
        name: &'a str,
    },
    /// A vault item, with or without an entry.
    Vault {
        /// The item's id. A new entry selects the item by it.
        item_id: &'a str,
        /// The item's `SHA256:...` fingerprint, which an entry may select it by.
        fingerprint: &'a str,
        /// The item's name, which an entry may select it by.
        item_name: &'a str,
        /// The policy the item carries. The entry can only tighten it.
        carried: &'a KeyPolicy,
        /// The name the key is served under: a new entry is named after it.
        served_name: &'a str,
        /// The vault that holds the item, by its `[vaults.<name>]` table: a new entry
        /// names it, and an entry of another vault is not the key's. `None` for the vault
        /// of a `[vault]` table, whose entries name none.
        vault: Option<&'a str>,
    },
}

/// The rewritten file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRewrite {
    /// The new text of the file.
    pub text: String,
    /// The entry that holds the key's settings, as `[keys.<entry>]` names it.
    pub entry: String,
    /// The key's policy by the new text.
    pub policy: KeyPolicy,
}

/// Why an edit cannot be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyEditError {
    /// The file as it is does not load: the edit would be written into a file the agent
    /// could not read either.
    InvalidBefore(ConfigErrors),
    /// The key file has no entry of that name.
    NoSuchEntry(String),
    /// A new entry would take a name another entry has.
    EntryExists(String),
    /// A new entry's name has characters a bare TOML key does not.
    InvalidName(String),
    /// The settings the edit asks for loosen what the vault item carries.
    BeyondItem {
        /// The key's name.
        key: String,
        /// The settings that would go past the item's.
        changes: Vec<PolicyChange>,
    },
    /// The rewritten file does not load.
    InvalidAfter(ConfigErrors),
    /// The rewritten file loads, and gives the key another policy than the one asked for.
    NotReachable {
        /// The key's name.
        key: String,
        /// What the file would give, against what was asked for.
        changes: Vec<PolicyChange>,
    },
}

impl fmt::Display for PolicyEditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBefore(errors) => write!(
                f,
                "the configuration has problems, so nothing is written into it; fix them first:\n{errors}"
            ),
            Self::NoSuchEntry(name) => {
                write!(f, "(keys.{name}): expected an entry for the key | received: none")
            }
            Self::EntryExists(name) => write!(
                f,
                "(keys.{name}): expected a name no entry has | received: an entry of that name"
            ),
            Self::InvalidName(name) => write!(
                f,
                "(keys.{name}): expected a name made of letters, digits, '_' or '-' | received: {name:?}"
            ),
            Self::BeyondItem { key, changes } => {
                for (index, change) in changes.iter().enumerate() {
                    if index > 0 {
                        f.write_str("\n")?;
                    }
                    write!(
                        f,
                        "(keys.{key}.{}): expected at most what the vault item allows, {} | received: {}",
                        change.setting, change.from, change.to
                    )?;
                }
                Ok(())
            }
            Self::InvalidAfter(errors) => {
                write!(
                    f,
                    "the edited configuration would not load, so nothing is written:\n{errors}"
                )
            }
            Self::NotReachable { key, changes } => {
                for (index, change) in changes.iter().enumerate() {
                    if index > 0 {
                        f.write_str("\n")?;
                    }
                    write!(
                        f,
                        "(keys.{key}.{}): expected {} | received: {} after the edit",
                        change.setting, change.to, change.from
                    )?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for PolicyEditError {}

/// Rewrites `text` so that `key` gets the policy `requested`. `current` is the key's
/// policy now: the settings that differ from it are the ones written, plus any the file
/// leaves to a default that the edit would move (a new gate changes the default retention).
///
/// # Errors
///
/// See [`PolicyEditError`]. Nothing is half-done: the text is returned only when it loads
/// and gives the key exactly `requested`.
pub fn rewrite_policy(
    text: &str,
    key: &EditedKey<'_>,
    current: &KeyPolicy,
    requested: &KeyPolicy,
) -> Result<PolicyRewrite, PolicyEditError> {
    let before: Config = text.parse().map_err(PolicyEditError::InvalidBefore)?;
    if let EditedKey::Vault { carried, served_name, .. } = key {
        let beyond: Vec<PolicyChange> = policy_changes(carried, requested)
            .into_iter()
            .filter(|change| change.loosens)
            .collect();
        if !beyond.is_empty() {
            return Err(PolicyEditError::BeyondItem {
                key: (*served_name).to_owned(),
                changes: beyond,
            });
        }
    }
    let (mut document, entry) = entry_document(text, &before, key)?;

    let mut settings: Vec<PolicySetting> =
        policy_changes(current, requested).iter().map(|change| change.setting).collect();
    // Two rounds: the changed settings, then any setting whose default the first round
    // moved. A third would write nothing new.
    for round in 0..2 {
        let mut table = entry_table(&mut document, &entry)
            .ok_or_else(|| PolicyEditError::NoSuchEntry(entry.clone()))?;
        for setting in &settings {
            write_setting(&mut table, *setting, requested);
        }
        let rewritten = with_line_endings_of(text, &document.to_string());
        let after: Config = rewritten.parse().map_err(PolicyEditError::InvalidAfter)?;
        let policy = policy_of_entry(&after, &entry, key)
            .ok_or_else(|| PolicyEditError::NoSuchEntry(entry.clone()))?;
        let remaining = policy_changes(&policy, requested);
        if remaining.is_empty() {
            return Ok(PolicyRewrite { text: rewritten, entry, policy });
        }
        settings = remaining.iter().map(|change| change.setting).collect();
        if round == 1 {
            return Err(PolicyEditError::NotReachable { key: entry, changes: remaining });
        }
    }
    unreachable!("the loop returns in its second round")
}

/// The document to edit and the entry that holds the key, created for a vault key that
/// has none.
fn entry_document(
    text: &str,
    before: &Config,
    key: &EditedKey<'_>,
) -> Result<(DocumentMut, String), PolicyEditError> {
    let parse = |text: &str| parse_document(text).map_err(PolicyEditError::InvalidBefore);
    match key {
        EditedKey::File { name } => {
            let exists = before
                .keys
                .iter()
                .any(|entry| entry.name == *name && entry.source.own_policy().is_some());
            if !exists {
                return Err(PolicyEditError::NoSuchEntry((*name).to_owned()));
            }
            Ok((parse(text)?, (*name).to_owned()))
        }
        EditedKey::Vault { item_id, fingerprint, item_name, served_name, vault, .. } => {
            let of_the_vault = |entry: &&crate::config::KeyConfig| {
                vault.is_none_or(|vault| entry.source.is_held_by_vault(vault))
            };
            let existing =
                before.keys.iter().filter(of_the_vault).find(|entry| match &entry.source {
                    KeySource::Vault { selector: VaultKeySelector::ItemId(id), .. } => {
                        id.eq_ignore_ascii_case(item_id)
                    }
                    KeySource::Vault {
                        selector: VaultKeySelector::Fingerprint(selected), ..
                    } => selected == fingerprint,
                    KeySource::Vault { selector: VaultKeySelector::ItemName(name), .. } => {
                        name == item_name
                    }
                    KeySource::File { .. }
                    | KeySource::SecurityKey { .. }
                    | KeySource::Tpm { .. }
                    | KeySource::SecureEnclave { .. } => false,
                });
            if let Some(existing) = existing {
                let mut document = parse(text)?;
                // A name can be given to another item later; the id cannot. The entry is
                // pinned to the item it is edited for.
                if let Some(EntryTable { table, .. }) = entry_table(&mut document, &existing.name)
                    && let Some(old) = table.get("item").cloned()
                {
                    table.remove("item");
                    let id = Value::from(*item_id);
                    let id = old.as_value().map_or_else(|| id.clone(), |old| in_place_of(old, &id));
                    table.insert("item_id", Item::Value(id));
                }
                return Ok((document, existing.name.clone()));
            }
            let taken = |candidate: &str| before.keys.iter().any(|entry| entry.name == candidate);
            let name = entry_name_for(served_name, taken);
            let mut lines = vec!["source = \"vault\"".to_owned()];
            if let Some(vault) = vault {
                lines.push(format!("vault = {}", Value::from(*vault)));
            }
            lines.push(format!("item_id = {}", Value::from(*item_id)));
            Ok((parse(&append_entry(text, &name, &lines))?, name))
        }
    }
}

/// `text` with a `[keys.<name>]` table for a TPM key appended: its provider key name and its
/// public key line, and no setting of its own, so the key is served under the defaults. The
/// rest of the file stays as it is.
///
/// # Errors
///
/// [`PolicyEditError::InvalidName`] for a name with characters outside letters, digits, `_` and
/// `-`; [`PolicyEditError::EntryExists`] when an entry has the name; and the errors of
/// the file not loading before or after. Nothing is returned that does not load as
/// the entry asked for.
pub fn add_tpm_entry(
    text: &str,
    name: &str,
    key_name: &str,
    public_key: &str,
) -> Result<String, PolicyEditError> {
    let lines = [
        "source = \"tpm\"".to_owned(),
        format!("key_name = {}", Value::from(key_name)),
        format!("public_key = {}", Value::from(public_key)),
    ];
    add_new_entry(text, name, &lines, |source| {
        matches!(source, KeySource::Tpm { key_name: k, public_key: p, .. }
            if k == key_name && p == public_key)
    })
}

/// `text` with a `[keys.<name>]` table for a Secure Enclave key appended: its wrapped blob
/// (base64) and its public key line, and no setting of its own, so the key is served under the
/// defaults. The rest of the file stays as it is.
///
/// # Errors
///
/// The same as [`add_tpm_entry`].
pub fn add_enclave_entry(
    text: &str,
    name: &str,
    blob: &str,
    public_key: &str,
) -> Result<String, PolicyEditError> {
    let lines = [
        "source = \"secure-enclave\"".to_owned(),
        format!("blob = {}", Value::from(blob)),
        format!("public_key = {}", Value::from(public_key)),
    ];
    add_new_entry(text, name, &lines, |source| {
        matches!(source, KeySource::SecureEnclave { blob: b, public_key: p, .. }
            if b == blob && p == public_key)
    })
}

/// What a new entry of a key file sets besides its path. A setting left `None` or empty is
/// not written, so the key takes the default of its gate.
#[derive(Debug, Clone, Copy, Default)]
pub struct NewFileEntry<'a> {
    /// The key file as the configuration names it: absolute or starting with `~/`.
    pub path: &'a str,
    /// The file has no passphrase, which the entry has to allow.
    pub allow_unencrypted: bool,
    /// `gate`, as the file writes it.
    pub gate: Option<&'a str>,
    /// `retain`, as the file writes it.
    pub retain: Option<&'a str>,
    /// `origins`.
    pub origins: &'a [String],
}

/// `text` with a `[keys.<name>]` table for a key file appended. The rest of the file stays
/// as it is.
///
/// # Errors
///
/// The same as [`add_tpm_entry`]; a gate, retention or origin the configuration refuses is
/// [`PolicyEditError::InvalidAfter`].
pub fn add_file_entry(
    text: &str,
    name: &str,
    entry: &NewFileEntry<'_>,
) -> Result<String, PolicyEditError> {
    let mut lines = vec![format!("path = {}", Value::from(entry.path))];
    if entry.allow_unencrypted {
        lines.push("allow_unencrypted = true".to_owned());
    }
    if let Some(gate) = entry.gate {
        lines.push(format!("gate = {}", Value::from(gate)));
    }
    if let Some(retain) = entry.retain {
        lines.push(format!("retain = {}", Value::from(retain)));
    }
    if !entry.origins.is_empty() {
        let origins: Array = entry.origins.iter().map(String::as_str).collect();
        lines.push(format!("origins = {}", Value::from(origins)));
    }
    add_new_entry(
        text,
        name,
        &lines,
        |source| matches!(source, KeySource::File { path, .. } if path == entry.path),
    )
}

/// `text` with the entry `name` of `lines` appended, loaded again to check that
/// `is_written` holds for what the agent would read.
fn add_new_entry(
    text: &str,
    name: &str,
    lines: &[String],
    is_written: impl Fn(&KeySource) -> bool,
) -> Result<String, PolicyEditError> {
    let before: Config = text.parse().map_err(PolicyEditError::InvalidBefore)?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(PolicyEditError::InvalidName(name.to_owned()));
    }
    if before.keys.iter().any(|entry| entry.name == name) {
        return Err(PolicyEditError::EntryExists(name.to_owned()));
    }
    let appended = append_entry(text, name, lines);
    let after: Config = appended.parse().map_err(PolicyEditError::InvalidAfter)?;
    let written = after
        .keys
        .iter()
        .find(|entry| entry.name == name)
        .is_some_and(|entry| is_written(&entry.source));
    if !written {
        return Err(not_loaded_as_written(name));
    }
    Ok(appended)
}

/// `text` with the table `[keys.<name>]` and `lines` appended.
fn append_entry(text: &str, name: &str, lines: &[String]) -> String {
    append_table(text, &format!("[keys.{name}]\n{}\n", lines.join("\n")))
}

/// `text` with `table` after a blank line at its end, in the line endings of `text`.
///
/// Appended as text: inserted into the file's own document, a table would come before the
/// comments that close the file, all of them in a file that holds nothing else.
pub(crate) fn append_table(text: &str, table: &str) -> String {
    let mut whole = text.to_owned();
    if !whole.is_empty() {
        if !whole.ends_with('\n') {
            whole.push('\n');
        }
        whole.push('\n');
    }
    whole.push_str(table);
    with_line_endings_of(text, &whole)
}

/// `text` without the `[keys.<name>]` entry, the rest of the file as it is.
///
/// # Errors
///
/// [`PolicyEditError::NoSuchEntry`] when no entry has the name, and the errors of the file
/// not loading before or after.
pub fn remove_entry(text: &str, name: &str) -> Result<String, PolicyEditError> {
    let before: Config = text.parse().map_err(PolicyEditError::InvalidBefore)?;
    if !before.keys.iter().any(|entry| entry.name == name) {
        return Err(PolicyEditError::NoSuchEntry(name.to_owned()));
    }
    let mut document = parse_document(text).map_err(PolicyEditError::InvalidBefore)?;
    let removed = document
        .get_mut("keys")
        .and_then(Item::as_table_like_mut)
        .and_then(|keys| keys.remove(name));
    if removed.is_none() {
        return Err(PolicyEditError::NoSuchEntry(name.to_owned()));
    }
    let rewritten = with_line_endings_of(text, &document.to_string());
    let after: Config = rewritten.parse().map_err(PolicyEditError::InvalidAfter)?;
    if after.keys.iter().any(|entry| entry.name == name) {
        return Err(not_loaded_as_written(name));
    }
    Ok(rewritten)
}

/// `text` as a document to edit, refused as a configuration that does not load is.
pub(crate) fn parse_document(text: &str) -> Result<DocumentMut, ConfigErrors> {
    DocumentMut::from_str(text).map_err(|error| {
        ConfigErrors(vec![crate::config::ConfigError {
            location: "config".to_owned(),
            message: error.to_string().trim_end().to_owned(),
        }])
    })
}

/// The edit loaded, and gave something other than what it wrote.
fn not_loaded_as_written(name: &str) -> PolicyEditError {
    PolicyEditError::InvalidAfter(ConfigErrors(vec![crate::config::ConfigError {
        location: format!("keys.{name}"),
        message: "expected the entry as it was written | received: another entry after loading"
            .to_owned(),
    }]))
}

/// A name for a new entry: `served_name` with every character a key name may not hold
/// replaced by `-`, and a number added when `taken` says it is in use.
#[must_use]
pub fn entry_name_for(served_name: &str, taken: impl Fn(&str) -> bool) -> String {
    // `.` is allowed in a name but splits a bare TOML key, so a new name goes without.
    let cleaned: String = served_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') { c } else { '-' })
        .collect();
    let base = if cleaned.trim_matches('-').is_empty() { "vault-key".to_owned() } else { cleaned };
    if !taken(&base) {
        return base;
    }
    (2..).map(|number| format!("{base}-{number}")).find(|name| !taken(name)).unwrap_or(base)
}

/// The `[keys.<entry>]` table, however the file writes it: a table, an inline table or
/// dotted keys.
fn entry_table<'d>(document: &'d mut DocumentMut, entry: &str) -> Option<EntryTable<'d>> {
    let item = document.get_mut("keys")?.as_table_like_mut()?.get_mut(entry)?;
    let inline = item.is_inline_table();
    Some(EntryTable { table: item.as_table_like_mut()?, inline })
}

/// An entry's table, and whether the file writes it inline: `{ path = "~/k" }`.
struct EntryTable<'d> {
    table: &'d mut dyn TableLike,
    inline: bool,
}

/// Sets `setting` of `entry` to its value in `policy`. A value already there is replaced
/// in place and keeps the whitespace and comment around it.
fn write_setting(entry: &mut EntryTable<'_>, setting: PolicySetting, policy: &KeyPolicy) {
    let table = &mut *entry.table;
    let strings = |items: Vec<String>| Value::Array(items.into_iter().collect::<Array>());
    let mut value = match setting {
        PolicySetting::Gate => Value::from(policy.gate.as_str()),
        PolicySetting::Retain => Value::from(policy.retain.to_string()),
        PolicySetting::MaxRetain => Value::from(policy.max_retain.to_string()),
        PolicySetting::RelockOn => {
            strings(policy.relock_on.iter().map(ToString::to_string).collect())
        }
        PolicySetting::Origins => strings(policy.origins.iter().map(ToString::to_string).collect()),
        PolicySetting::Prompt => Value::from(policy.prompt.to_string()),
        PolicySetting::Burst => Value::from(policy.burst),
        PolicySetting::SignSession => Value::from(format_sign_session(policy.sign_session)),
    };
    match table.get_mut(setting.as_str()).and_then(Item::as_value_mut) {
        Some(old) => *old = in_place_of(old, &value),
        None => {
            if entry.inline {
                // The space before the closing brace belongs to the last value: it moves to
                // the value that is last now.
                let last = table.iter_mut().last().and_then(|(_, item)| item.as_value_mut());
                if let Some(last) = last {
                    let suffix = last.decor().suffix().and_then(|suffix| suffix.as_str());
                    if let Some(suffix) = suffix.filter(|suffix| suffix.trim().is_empty()) {
                        value.decor_mut().set_suffix(suffix.to_owned());
                        last.decor_mut().set_suffix("");
                    }
                }
            }
            table.insert(setting.as_str(), Item::Value(value));
        }
    }
}

/// `new` with the whitespace and the comment around `old`.
pub(crate) fn in_place_of(old: &Value, new: &Value) -> Value {
    let mut new = new.clone();
    *new.decor_mut() = old.decor().clone();
    new
}

/// The policy `config` gives the key of `entry`.
fn policy_of_entry(config: &Config, entry: &str, key: &EditedKey<'_>) -> Option<KeyPolicy> {
    let configured = config.keys.iter().find(|configured| configured.name == entry)?;
    match (&configured.source, key) {
        (
            KeySource::File { policy, .. }
            | KeySource::SecurityKey { policy, .. }
            | KeySource::Tpm { policy, .. }
            | KeySource::SecureEnclave { policy, .. },
            EditedKey::File { .. },
        ) => Some(policy.clone()),
        (KeySource::Vault { tighten, .. }, EditedKey::Vault { carried, .. }) => {
            Some(carried.tightened_by(tighten))
        }
        _ => None,
    }
}

/// True when every line of `text` ends in `\r\n`, as in a file written on Windows.
pub(crate) fn uses_crlf(text: &str) -> bool {
    text.contains("\r\n") && text.matches('\n').count() == text.matches("\r\n").count()
}

/// `rewritten` with the line endings of `original`: the lines the edit added end in
/// `\r\n` when every line of the original does.
pub(crate) fn with_line_endings_of(original: &str, rewritten: &str) -> String {
    if !uses_crlf(original) {
        return rewritten.to_owned();
    }
    let mut converted = String::with_capacity(rewritten.len() + 16);
    let mut previous = '\0';
    for c in rewritten.chars() {
        if c == '\n' && previous != '\r' {
            converted.push('\r');
        }
        converted.push(c);
        previous = c;
    }
    converted
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use super::*;
    use crate::policy::{Gate, OriginRule, PolicyOverride, PromptMode, RelockEvent, Retention};

    /// The override the vault entry `entry` writes.
    fn override_of(config: &Config, entry: &str) -> PolicyOverride {
        match &config.keys.iter().find(|key| key.name == entry).unwrap().source {
            KeySource::Vault { tighten, .. } => tighten.clone(),
            other => panic!("expected a vault entry | received: {other:?}"),
        }
    }

    fn file_policy(text: &str, name: &str) -> KeyPolicy {
        let config: Config = text.parse().unwrap();
        let source = &config.keys.iter().find(|key| key.name == name).unwrap().source;
        source.own_policy().cloned().unwrap_or_else(|| {
            panic!("expected a key file or a security key | received: {source:?}")
        })
    }

    /// Edits file key `name` of `text` with `edit`, and returns the new text.
    fn edit_file_key(text: &str, name: &str, edit: impl FnOnce(&mut KeyPolicy)) -> String {
        let current = file_policy(text, name);
        let mut requested = current.clone();
        edit(&mut requested);
        let rewrite = rewrite_policy(text, &EditedKey::File { name }, &current, &requested)
            .unwrap_or_else(|error| panic!("expected a rewrite | received: {error}"));
        assert_eq!(rewrite.policy, requested, "(keys.{name}): expected the requested policy");
        rewrite.text
    }

    fn assert_text(label: &str, received: &str, expected: &str) {
        assert!(
            received == expected,
            "({label}): expected the file with only the edited values changed\n--- expected\n{expected}\n--- received\n{received}"
        );
    }

    const COMMENTED: &str = r#"# chaveiro configuration
# Hand-written; keep the comments.

[agent]
prompt_timeout = "60s"   # long enough for a hardware key

[keys.git-signing]   # signs commits
path = "~/.ssh/id_ed25519_git"
gate = "confirm"     # ask every time
retain = "8h"        # a working day
origins = [ "local" ]

# The infra key is strict.
[keys.infra]
path = "~/.ssh/id_infra"
gate = "passphrase"
"#;

    #[test]
    fn a_document_that_is_not_toml_is_refused_at_the_config() {
        let refused = parse_document("[keys.a\n").unwrap_err().0;
        assert_eq!(refused.len(), 1, "(refusals): expected one | received: {refused:?}");
        assert_eq!(refused[0].location, "config");
        assert!(
            !refused[0].message.is_empty() && !refused[0].message.ends_with('\n'),
            "(message): expected the parser's words, trimmed | received: {:?}",
            refused[0].message
        );
        assert!(parse_document(COMMENTED).is_ok(), "(commented file): expected a document");
    }

    #[test]
    fn a_changed_value_is_replaced_in_place_with_its_comment() {
        let received = edit_file_key(COMMENTED, "git-signing", |policy| {
            policy.gate = Gate::None;
        });
        // `burst` defaults to true for `confirm` only: it is written to stay as it was.
        let expected = COMMENTED
            .replace(
                "gate = \"confirm\"     # ask every time",
                "gate = \"none\"     # ask every time",
            )
            .replace("origins = [ \"local\" ]\n", "origins = [ \"local\" ]\nburst = true\n");
        assert_text("gate in place", &received, &expected);
    }

    #[test]
    fn a_setting_the_entry_did_not_write_is_added_at_its_end() {
        let received = edit_file_key(COMMENTED, "git-signing", |policy| {
            // Not the default on any system: screen-lock and suspend are the whole default
            // on macOS, which reports no logout.
            policy.relock_on = BTreeSet::from([RelockEvent::Suspend]);
            policy.burst = false;
        });
        let expected = COMMENTED.replace(
            "origins = [ \"local\" ]\n",
            "origins = [ \"local\" ]\nrelock_on = [\"suspend\"]\nburst = false\n",
        );
        assert_text("added settings", &received, &expected);
    }

    #[test]
    fn a_security_key_entry_is_edited_like_a_key_file_and_keeps_to_what_applies() {
        let text = "[keys.fido]\nsource = \"security-key\"\npath = \"~/.ssh/id_ed25519_sk\" # on the red key\n";
        let received = edit_file_key(text, "fido", |policy| {
            policy.gate = Gate::None;
            policy.burst = false;
        });
        assert_text(
            "security key entry",
            &received,
            "[keys.fido]\nsource = \"security-key\"\npath = \"~/.ssh/id_ed25519_sk\" # on the red key\ngate = \"none\"\nburst = false\n",
        );

        // A retention a device key cannot have is refused, as the file would refuse it.
        let current = file_policy(text, "fido");
        let mut requested = current.clone();
        requested.retain = Retention::Session;
        let error = rewrite_policy(text, &EditedKey::File { name: "fido" }, &current, &requested)
            .unwrap_err();
        assert!(
            matches!(&error, PolicyEditError::InvalidAfter(errors)
                if errors.to_string().contains("keys.fido.retain")),
            "(retention on a security key): expected InvalidAfter naming keys.fido.retain | received: {error}"
        );
    }

    #[test]
    fn a_list_is_replaced_whole_and_keeps_its_comment() {
        let text = "[keys.k]\npath = \"~/k\"\norigins = [\"local\"] # where from\n";
        let received = edit_file_key(text, "k", |policy| {
            policy.origins = vec![OriginRule::Local, "forwarded:*.example.com".parse().unwrap()];
        });
        assert_text(
            "origins",
            &received,
            "[keys.k]\npath = \"~/k\"\norigins = [\"local\", \"forwarded:*.example.com\"] # where from\n",
        );
    }

    #[test]
    fn a_gate_that_moves_the_default_retention_writes_the_retention_too() {
        // `gate = "none"` alone would keep the key until logout: the edit asks for 8h.
        let text = "[keys.k]\npath = \"~/k\"\n";
        let received = edit_file_key(text, "k", |policy| policy.gate = Gate::None);
        assert_text(
            "profile default",
            &received,
            "[keys.k]\npath = \"~/k\"\ngate = \"none\"\nretain = \"8h\"\nmax_retain = \"8h\"\nburst = true\n",
        );
    }

    #[test]
    fn an_inline_table_is_edited_inline() {
        let text = "[keys]\ngit = { path = \"~/g\", gate = \"confirm\" }  # inline\nother = { path = \"~/o\" }\n";
        let received = edit_file_key(text, "git", |policy| {
            policy.gate = Gate::None;
            policy.retain = Retention::Session;
            policy.max_retain = Retention::Session;
        });
        assert_text(
            "inline",
            &received,
            "[keys]\ngit = { path = \"~/g\", gate = \"none\", retain = \"session\", max_retain = \"session\", burst = true }  # inline\nother = { path = \"~/o\" }\n",
        );
    }

    #[test]
    fn dotted_keys_stay_dotted() {
        let text = "[keys]\ngit.path = \"~/g\"\ngit.gate = \"confirm\" # dotted\n\n[vault]\nserver = \"https://v.example.com\"\n";
        let received = edit_file_key(text, "git", |policy| {
            policy.gate = Gate::Passphrase;
            policy.retain = Retention::Never;
            policy.max_retain = Retention::Never;
            policy.burst = false;
        });
        assert_text(
            "dotted",
            &received,
            "[keys]\ngit.path = \"~/g\"\ngit.gate = \"passphrase\" # dotted\ngit.retain = \"never\"\ngit.max_retain = \"never\"\ngit.burst = false\n\n[vault]\nserver = \"https://v.example.com\"\n",
        );
    }

    #[test]
    fn a_windows_file_keeps_its_crlf_line_endings_on_the_lines_it_gains() {
        let text = "# Windows\r\n[keys.k]\r\npath = '~\\keys\\k'\r\ngate = \"confirm\"\r\n\r\n[keys.other]\r\npath = \"~/o\"\r\n";
        let received = edit_file_key(text, "k", |policy| {
            policy.gate = Gate::None;
            policy.retain = Retention::Session;
            policy.max_retain = Retention::Session;
        });
        assert_text(
            "crlf",
            &received,
            "# Windows\r\n[keys.k]\r\npath = '~\\keys\\k'\r\ngate = \"none\"\r\nretain = \"session\"\r\nmax_retain = \"session\"\r\nburst = true\r\n\r\n[keys.other]\r\npath = \"~/o\"\r\n",
        );
    }

    #[test]
    fn other_tables_and_the_rest_of_the_file_are_byte_identical() {
        let received = edit_file_key(COMMENTED, "infra", |policy| {
            policy.origins = vec![OriginRule::Local, OriginRule::Wsl];
        });
        let expected = format!("{COMMENTED}origins = [\"local\", \"wsl\"]\n");
        assert_text("other tables", &received, &expected);
    }

    fn vault_item_policy() -> KeyPolicy {
        KeyPolicy {
            gate: Gate::Confirm,
            retain: Retention::Session,
            max_retain: Retention::Session,
            relock_on: BTreeSet::new(),
            origins: vec![OriginRule::Local, OriginRule::Wsl],
            prompt: PromptMode::Any,
            burst: true,
            sign_session: Duration::ZERO,
        }
    }

    fn vault_key<'a>(carried: &'a KeyPolicy, served_name: &'a str) -> EditedKey<'a> {
        EditedKey::Vault {
            item_id: "0f1e2d3c-aaaa-bbbb-cccc-000000000001",
            fingerprint: "SHA256:vaultkey",
            item_name: "GitHub deploy",
            carried,
            served_name,
            vault: None,
        }
    }

    /// #208: a key of a vault among several gets an entry that names its vault, and an
    /// entry of another vault that selects the same item name is left alone.
    #[test]
    fn a_vault_key_of_a_named_vault_gets_an_entry_naming_it() {
        let carried = vault_item_policy();
        let requested = KeyPolicy { origins: vec![OriginRule::Local], ..carried.clone() };
        let text = "[vaults.home]\nserver = \"https://v.example.com\"\n\
                    [vaults.work]\nkind = \"keepass\"\npath = \"~/work.kdbx\"\n\
                    [keys.deploy]\nsource = \"vault\"\nvault = \"home\"\nitem = \"GitHub deploy\"\n";
        let key = EditedKey::Vault {
            item_id: "0f1e2d3c-aaaa-bbbb-cccc-000000000001",
            fingerprint: "SHA256:vaultkey",
            item_name: "GitHub deploy",
            carried: &carried,
            served_name: "GitHub deploy",
            vault: Some("work"),
        };
        let rewrite = rewrite_policy(text, &key, &carried, &requested).unwrap();
        assert_eq!(rewrite.entry, "GitHub-deploy", "(entry): expected a new one beside home's");
        assert!(
            rewrite.text.ends_with(
                "[keys.GitHub-deploy]\nsource = \"vault\"\nvault = \"work\"\nitem_id = \"0f1e2d3c-aaaa-bbbb-cccc-000000000001\"\norigins = [\"local\"]\n"
            ),
            "(new entry of vault work): expected it to name the vault | received: {}",
            rewrite.text
        );
        assert_eq!(rewrite.policy, requested);
    }

    #[test]
    fn a_vault_key_without_an_entry_gets_one_selected_by_item_id() {
        let carried = vault_item_policy();
        let requested = KeyPolicy {
            gate: Gate::Master,
            retain: Retention::Never,
            max_retain: Retention::Never,
            burst: false,
            ..carried.clone()
        };
        let text = "[vault]\nserver = \"https://v.example.com\" # mine\n";
        let rewrite =
            rewrite_policy(text, &vault_key(&carried, "GitHub deploy"), &carried, &requested)
                .unwrap();
        assert_eq!(rewrite.entry, "GitHub-deploy");
        assert_text(
            "new vault entry",
            &rewrite.text,
            "[vault]\nserver = \"https://v.example.com\" # mine\n\n[keys.GitHub-deploy]\nsource = \"vault\"\nitem_id = \"0f1e2d3c-aaaa-bbbb-cccc-000000000001\"\ngate = \"master\"\nretain = \"never\"\nmax_retain = \"never\"\nburst = false\n",
        );
        assert_eq!(rewrite.policy, requested);
    }

    #[test]
    fn a_missing_file_becomes_one_entry() {
        let carried = vault_item_policy();
        let requested = KeyPolicy { origins: vec![OriginRule::Local], ..carried.clone() };
        let rewrite =
            rewrite_policy("", &vault_key(&carried, "deploy"), &carried, &requested).unwrap();
        assert_text(
            "empty file",
            &rewrite.text,
            "[keys.deploy]\nsource = \"vault\"\nitem_id = \"0f1e2d3c-aaaa-bbbb-cccc-000000000001\"\norigins = [\"local\"]\n",
        );
    }

    #[test]
    fn an_entry_that_selects_by_name_is_pinned_to_the_item_id() {
        let carried = vault_item_policy();
        let text = "[keys.deploy]\nsource = \"vault\"\nitem = \"GitHub deploy\" # by name\norigins = [\"local\"]\n";
        let current = carried.tightened_by(&override_of(&text.parse().unwrap(), "deploy"));
        let requested = KeyPolicy {
            gate: Gate::Master,
            retain: Retention::Never,
            max_retain: Retention::Never,
            burst: false,
            ..current.clone()
        };
        let rewrite =
            rewrite_policy(text, &vault_key(&carried, "deploy"), &current, &requested).unwrap();
        assert_text(
            "pinned",
            &rewrite.text,
            "[keys.deploy]\nsource = \"vault\"\norigins = [\"local\"]\nitem_id = \"0f1e2d3c-aaaa-bbbb-cccc-000000000001\" # by name\ngate = \"master\"\nretain = \"never\"\nmax_retain = \"never\"\nburst = false\n",
        );
    }

    #[test]
    fn a_vault_key_can_loosen_its_entry_back_to_the_item_but_never_past_it() {
        let carried = vault_item_policy();
        let text = "[keys.deploy]\nsource = \"vault\"\nfingerprint = \"SHA256:vaultkey\"\norigins = [\"local\"]\n";
        let current = carried.tightened_by(&override_of(&text.parse().unwrap(), "deploy"));
        assert_eq!(current.origins, [OriginRule::Local]);

        // Back to what the item allows: written, and loosening.
        let rewrite =
            rewrite_policy(text, &vault_key(&carried, "deploy"), &current, &carried).unwrap();
        assert_eq!(rewrite.policy, carried);
        assert!(
            rewrite.text.contains("origins = [\"local\", \"wsl\"]"),
            "received: {}",
            rewrite.text
        );

        // Past it: refused, each setting named, before anything is written.
        let looser = KeyPolicy {
            gate: Gate::None,
            origins: vec![OriginRule::Local, OriginRule::Wsl, OriginRule::Unknown],
            ..carried.clone()
        };
        let error =
            rewrite_policy(text, &vault_key(&carried, "deploy"), &current, &looser).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(keys.deploy.gate): expected at most what the vault item allows, confirm | received: none\n\
             (keys.deploy.origins): expected at most what the vault item allows, [local, wsl] | received: [local, wsl, unknown]"
        );
    }

    #[test]
    fn a_result_the_configuration_refuses_is_not_returned() {
        let text = "[keys.k]\npath = \"~/k\"\n";
        let current = file_policy(text, "k");
        // A passphrase gate with a retention: the configuration refuses it.
        let requested = KeyPolicy { gate: Gate::Passphrase, ..current.clone() };
        let error =
            rewrite_policy(text, &EditedKey::File { name: "k" }, &current, &requested).unwrap_err();
        assert!(
            matches!(&error, PolicyEditError::InvalidAfter(errors) if errors.to_string().contains("(keys.k.retain): expected never with gate = \"passphrase\"")),
            "(passphrase with 8h): expected InvalidAfter naming keys.k.retain | received: {error}"
        );
    }

    #[test]
    fn a_file_that_does_not_load_is_not_edited() {
        let error = rewrite_policy(
            "[keys.k]\npath = \"~/k\"\ngatee = 1\n",
            &EditedKey::File { name: "k" },
            &KeyPolicy::vault_default(),
            &KeyPolicy::vault_default(),
        )
        .unwrap_err();
        assert!(matches!(error, PolicyEditError::InvalidBefore(_)), "received: {error}");
        let unknown = rewrite_policy(
            "[keys.k]\npath = \"~/k\"\n",
            &EditedKey::File { name: "other" },
            &KeyPolicy::vault_default(),
            &KeyPolicy::vault_default(),
        )
        .unwrap_err();
        assert_eq!(
            unknown.to_string(),
            "(keys.other): expected an entry for the key | received: none"
        );
    }

    #[test]
    fn new_entry_names_are_safe_and_unique() {
        assert_eq!(entry_name_for("GitHub deploy", |_| false), "GitHub-deploy");
        assert_eq!(entry_name_for("a.b", |_| false), "a-b");
        assert_eq!(entry_name_for("ключ", |_| false), "vault-key");
        assert_eq!(entry_name_for("git", |name| name == "git" || name == "git-2"), "git-3");
    }

    const TPM_PUBLIC_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNh";

    #[test]
    fn a_file_entry_is_appended_with_only_the_settings_given() {
        let text = "# keys\r\n[agent]\r\nburst = \"30s\"\r\n";
        let bare = NewFileEntry { path: "~/.ssh/id_ed25519", ..NewFileEntry::default() };
        assert_text(
            "bare entry",
            &add_file_entry(text, "work", &bare).unwrap(),
            "# keys\r\n[agent]\r\nburst = \"30s\"\r\n\r\n[keys.work]\r\npath = \"~/.ssh/id_ed25519\"\r\n",
        );
        let origins = ["local".to_owned(), "forwarded:*.example.com".to_owned()];
        let set = NewFileEntry {
            path: "~/.ssh/id_ci",
            allow_unencrypted: true,
            gate: Some("none"),
            retain: Some("session"),
            origins: &origins,
        };
        let written = add_file_entry("", "ci", &set).unwrap();
        assert_text(
            "entry with every setting",
            &written,
            "[keys.ci]\npath = \"~/.ssh/id_ci\"\nallow_unencrypted = true\ngate = \"none\"\n\
             retain = \"session\"\norigins = [\"local\", \"forwarded:*.example.com\"]\n",
        );
        assert!(written.parse::<Config>().is_ok());
    }

    #[test]
    fn a_file_entry_refuses_a_taken_name_and_a_setting_the_configuration_refuses() {
        let entry = NewFileEntry { path: "~/.ssh/a", ..NewFileEntry::default() };
        let taken = add_file_entry("[keys.a]\npath = \"~/x\"\n", "a", &entry);
        assert_eq!(taken, Err(PolicyEditError::EntryExists("a".into())));
        let wrong = NewFileEntry { gate: Some("sometimes"), ..entry };
        let refused = add_file_entry("", "a", &wrong);
        assert!(
            matches!(refused, Err(PolicyEditError::InvalidAfter(_))),
            "(gate sometimes): expected InvalidAfter | received: {refused:?}"
        );
    }

    #[test]
    fn a_tpm_entry_is_appended_and_the_rest_of_the_file_stays_byte_identical() {
        let received =
            add_tpm_entry(COMMENTED, "laptop", "chaveiro-ssh-user-laptop", TPM_PUBLIC_KEY).unwrap();
        let expected = format!(
            "{COMMENTED}\n[keys.laptop]\nsource = \"tpm\"\nkey_name = \"chaveiro-ssh-user-laptop\"\npublic_key = \"{TPM_PUBLIC_KEY}\"\n"
        );
        assert_text("tpm entry appended", &received, &expected);
        let config: Config = received.parse().unwrap();
        let entry = config.keys.iter().find(|key| key.name == "laptop").unwrap();
        assert!(
            matches!(&entry.source, KeySource::Tpm { key_name, public_key, .. }
                if key_name == "chaveiro-ssh-user-laptop" && public_key == TPM_PUBLIC_KEY),
            "(keys.laptop): expected a TPM entry with the names written | received: {:?}",
            entry.source
        );
    }

    #[test]
    fn a_tpm_entry_goes_into_an_empty_or_unterminated_or_windows_file() {
        let in_empty =
            add_tpm_entry("", "laptop", "chaveiro-ssh-user-laptop", TPM_PUBLIC_KEY).unwrap();
        assert_text(
            "empty file",
            &in_empty,
            &format!(
                "[keys.laptop]\nsource = \"tpm\"\nkey_name = \"chaveiro-ssh-user-laptop\"\npublic_key = \"{TPM_PUBLIC_KEY}\"\n"
            ),
        );
        let unterminated = add_tpm_entry(
            "[agent]\nprompt_timeout = \"60s\"",
            "laptop",
            "chaveiro-ssh-user-laptop",
            TPM_PUBLIC_KEY,
        )
        .unwrap();
        assert!(
            unterminated.starts_with("[agent]\nprompt_timeout = \"60s\"\n\n[keys.laptop]\n"),
            "(unterminated last line): expected a line break and a blank line before the entry | received: {unterminated:?}"
        );
        let windows = add_tpm_entry(
            "# Windows\r\n[agent]\r\n",
            "laptop",
            "chaveiro-ssh-user-laptop",
            TPM_PUBLIC_KEY,
        )
        .unwrap();
        assert_text(
            "crlf",
            &windows,
            &format!(
                "# Windows\r\n[agent]\r\n\r\n[keys.laptop]\r\nsource = \"tpm\"\r\nkey_name = \"chaveiro-ssh-user-laptop\"\r\npublic_key = \"{TPM_PUBLIC_KEY}\"\r\n"
            ),
        );
    }

    #[test]
    fn a_tpm_entry_refuses_a_taken_or_unsafe_name_and_a_file_that_does_not_load() {
        assert!(
            matches!(
                add_tpm_entry(COMMENTED, "infra", "k", TPM_PUBLIC_KEY),
                Err(PolicyEditError::EntryExists(name)) if name == "infra"
            ),
            "(taken name): expected EntryExists"
        );
        for name in ["", "a b", "a.b", "a]\n[keys.x", "ключ"] {
            assert!(
                matches!(
                    add_tpm_entry(COMMENTED, name, "k", TPM_PUBLIC_KEY),
                    Err(PolicyEditError::InvalidName(received)) if received == name
                ),
                "({name:?}): expected InvalidName"
            );
        }
        assert!(
            matches!(
                add_tpm_entry("[keys.k\n", "laptop", "chaveiro-ssh-user-laptop", TPM_PUBLIC_KEY),
                Err(PolicyEditError::InvalidBefore(_))
            ),
            "(file that does not parse): expected InvalidBefore"
        );
        // A line the entry's own validation refuses is not written.
        assert!(
            matches!(
                add_tpm_entry(COMMENTED, "laptop", "chaveiro-ssh-user-laptop", "ssh-ed25519 AAAA"),
                Err(PolicyEditError::InvalidAfter(_))
            ),
            "(public key of another algorithm): expected InvalidAfter"
        );
    }

    #[test]
    fn a_device_entry_that_loads_as_another_than_asked_for_is_not_written() {
        let lines = [
            "source = \"tpm\"".to_owned(),
            "key_name = \"chaveiro-ssh-user-laptop\"".to_owned(),
            format!("public_key = \"{TPM_PUBLIC_KEY}\""),
        ];
        let refused = add_new_entry(COMMENTED, "laptop", &lines, |_| false);
        assert_eq!(
            refused,
            Err(not_loaded_as_written("laptop")),
            "(entry that reads back different): expected InvalidAfter"
        );
    }

    const ENCLAVE_BLOB: &str = "AAECAwQFBgcICQ==";

    #[test]
    fn a_secure_enclave_entry_is_appended_and_the_rest_of_the_file_stays_byte_identical() {
        let received = add_enclave_entry(COMMENTED, "mac", ENCLAVE_BLOB, TPM_PUBLIC_KEY).unwrap();
        let expected = format!(
            "{COMMENTED}\n[keys.mac]\nsource = \"secure-enclave\"\nblob = \"{ENCLAVE_BLOB}\"\npublic_key = \"{TPM_PUBLIC_KEY}\"\n"
        );
        assert_text("secure enclave entry appended", &received, &expected);
        let config: Config = received.parse().unwrap();
        let entry = config.keys.iter().find(|key| key.name == "mac").unwrap();
        assert!(
            matches!(&entry.source, KeySource::SecureEnclave { blob, public_key, .. }
                if blob == ENCLAVE_BLOB && public_key == TPM_PUBLIC_KEY),
            "(keys.mac): expected a Secure Enclave entry with the values written | received: {:?}",
            entry.source
        );
        let windows = add_enclave_entry(
            &COMMENTED.replace('\n', "\r\n"),
            "mac",
            ENCLAVE_BLOB,
            TPM_PUBLIC_KEY,
        )
        .unwrap();
        assert!(
            windows.ends_with(&format!(
                "[keys.mac]\r\nsource = \"secure-enclave\"\r\nblob = \"{ENCLAVE_BLOB}\"\r\npublic_key = \"{TPM_PUBLIC_KEY}\"\r\n"
            )),
            "(file with CRLF): expected the entry in CRLF | received: {windows:?}"
        );
    }

    #[test]
    fn a_secure_enclave_entry_refuses_a_taken_or_unsafe_name_and_values_that_do_not_load() {
        assert!(
            matches!(
                add_enclave_entry(COMMENTED, "infra", ENCLAVE_BLOB, TPM_PUBLIC_KEY),
                Err(PolicyEditError::EntryExists(name)) if name == "infra"
            ),
            "(taken name): expected EntryExists"
        );
        for name in ["", "a b", "a.b", "a]\n[keys.x", "ключ"] {
            assert!(
                matches!(
                    add_enclave_entry(COMMENTED, name, ENCLAVE_BLOB, TPM_PUBLIC_KEY),
                    Err(PolicyEditError::InvalidName(received)) if received == name
                ),
                "({name:?}): expected InvalidName"
            );
        }
        assert!(
            matches!(
                add_enclave_entry("[keys.k\n", "mac", ENCLAVE_BLOB, TPM_PUBLIC_KEY),
                Err(PolicyEditError::InvalidBefore(_))
            ),
            "(file that does not parse): expected InvalidBefore"
        );
        for (label, blob, public_key) in [
            ("a blob that is not base64", "not base64!", TPM_PUBLIC_KEY),
            ("a public key of another algorithm", ENCLAVE_BLOB, "ssh-ed25519 AAAA"),
        ] {
            assert!(
                matches!(
                    add_enclave_entry(COMMENTED, "mac", blob, public_key),
                    Err(PolicyEditError::InvalidAfter(_))
                ),
                "({label}): expected InvalidAfter"
            );
        }
    }

    #[test]
    fn adding_then_removing_a_secure_enclave_entry_gives_the_file_back() {
        let with = add_enclave_entry(COMMENTED, "mac", ENCLAVE_BLOB, TPM_PUBLIC_KEY).unwrap();
        let without = remove_entry(&with, "mac").unwrap();
        assert_eq!(
            without.trim_end(),
            COMMENTED.trim_end(),
            "(add then remove): expected the original file"
        );
    }

    #[test]
    fn an_entry_is_removed_with_its_comment_and_the_others_stay_byte_identical() {
        let received = remove_entry(COMMENTED, "git-signing").unwrap();
        assert!(
            !received.contains("git-signing") && received.contains("[keys.infra]"),
            "(remove git-signing): expected only that table gone | received:\n{received}"
        );
        assert!(
            received.contains("# The infra key is strict.\n[keys.infra]\npath = \"~/.ssh/id_infra\"\ngate = \"passphrase\"\n"),
            "(remove git-signing): expected the infra entry as it was | received:\n{received}"
        );
        assert!(
            received.starts_with("# chaveiro configuration\n# Hand-written; keep the comments.\n\n[agent]\nprompt_timeout = \"60s\""),
            "(remove git-signing): expected the head of the file as it was | received:\n{received}"
        );
    }

    #[test]
    fn adding_then_removing_a_tpm_entry_gives_the_file_back() {
        let with =
            add_tpm_entry(COMMENTED, "laptop", "chaveiro-ssh-user-laptop", TPM_PUBLIC_KEY).unwrap();
        let without = remove_entry(&with, "laptop").unwrap();
        // The blank line that separated the entry stays: only the table itself goes.
        assert_eq!(
            without.trim_end(),
            COMMENTED.trim_end(),
            "(add then remove): expected the original file"
        );
    }

    #[test]
    fn removing_an_entry_that_is_not_there_or_from_a_broken_file_is_refused() {
        assert!(
            matches!(
                remove_entry(COMMENTED, "laptop"),
                Err(PolicyEditError::NoSuchEntry(name)) if name == "laptop"
            ),
            "(no such entry): expected NoSuchEntry"
        );
        assert!(
            matches!(remove_entry("[keys.k\n", "k"), Err(PolicyEditError::InvalidBefore(_))),
            "(file that does not parse): expected InvalidBefore"
        );
    }

    #[test]
    fn removing_an_entry_keeps_a_windows_file_crlf() {
        let text = "[agent]\r\nprompt_timeout = \"60s\"\r\n\r\n[keys.a]\r\npath = \"~/a\"\r\n\r\n[keys.b]\r\npath = \"~/b\"\r\n";
        let received = remove_entry(text, "a").unwrap();
        assert_text(
            "crlf remove",
            &received,
            "[agent]\r\nprompt_timeout = \"60s\"\r\n\r\n[keys.b]\r\npath = \"~/b\"\r\n",
        );
    }

    #[test]
    fn a_retention_ladder_value_round_trips_through_the_file() {
        let text = "[keys.k]\npath = \"~/k\"\n";
        let received = edit_file_key(text, "k", |policy| {
            policy.retain = Retention::For(Duration::from_secs(90 * 60));
            policy.max_retain = Retention::For(Duration::from_secs(90 * 60));
        });
        assert_eq!(file_policy(&received, "k").retain.to_string(), "1h30m");
    }
}
