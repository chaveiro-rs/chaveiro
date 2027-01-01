// SPDX-License-Identifier: GPL-3.0-or-later

//! The options of an SSH key: its type, its policy and, for a key file, its entry.

use chaveiro_core::policy::Retention;
use chaveiro_proto::{SshKeyMaterial, VaultNewSshKey, VaultSshKeyChanges, VaultSshKeyPolicy};

use super::item_options::WriteOptions;
use super::options::{option_misplaced, option_value};
use super::parse::command_error;
use super::{AskedSecret, Command, ItemChanges, KeyFileToAdd};
use crate::command_table::command_words;

/// The write options a new SSH key item takes, and the commands that take each.
pub(super) const SSH_KEY_ITEM_OPTIONS: [(&str, &str); 4] = [
    ("--name", "vault edit or ssh import"),
    ("--notes", "vault add, vault edit, ssh new or ssh import"),
    ("--favorite", "vault add, vault edit, ssh new or ssh import"),
    ("--folder", "vault add, vault edit, vault list, ssh new or ssh import"),
];

/// The options of a key's type and policy: `ssh new` and `ssh import` take all but
/// `--reset-policy`, `vault edit --type ssh-key` all but `--type`, which names the item type
/// there.
pub(super) const SSH_KEY_OPTIONS: [&str; 11] = [
    "--type",
    "--gate",
    "--retain",
    "--max-retain",
    "--origins",
    "--relock-on",
    "--prompt",
    "--burst",
    "--no-burst",
    "--sign-session",
    "--reset-policy",
];

/// The key type and policy options, as given.
#[derive(Default)]
pub(super) struct SshKeyOptions {
    /// Each option given, by name, to say which one a command does not take.
    pub(super) given: Vec<&'static str>,
    algorithm: Option<String>,
    policy: VaultSshKeyPolicy,
    /// The settings `--reset-policy` takes off an SSH key item, in the order given.
    reset: Vec<String>,
}

impl SshKeyOptions {
    /// The option `--<long>` among these.
    pub(super) fn named(long: &str) -> Option<&'static str> {
        SSH_KEY_OPTIONS.iter().find(|option| option.strip_prefix("--") == Some(long)).copied()
    }

    /// The value of `--type`, taken out as the type of a vault item rather than of a key.
    pub(super) fn take_item_type(&mut self) -> Option<String> {
        self.given.retain(|option| *option != "--type");
        self.algorithm.take()
    }

    /// Takes option `name`, one of [`SshKeyOptions::named`], and its value from `parser`.
    /// The values are checked by the agent, with the reader a sync uses, so that what is
    /// saved reads back as given.
    pub(super) fn take(
        &mut self,
        name: &'static str,
        parser: &mut lexopt::Parser,
    ) -> Result<(), String> {
        self.given.push(name);
        let list = |text: String| -> Vec<String> {
            text.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(String::from)
                .collect()
        };
        let policy = &mut self.policy;
        match name {
            "--type" => self.algorithm = Some(option_value(parser, name, "a key type")?),
            "--gate" => policy.gate = Some(option_value(parser, name, "a gate")?),
            "--retain" => policy.retain = Some(option_value(parser, name, "a time")?),
            "--max-retain" => policy.max_retain = Some(option_value(parser, name, "a time")?),
            "--origins" => policy.origins = Some(list(option_value(parser, name, "a list")?)),
            "--relock-on" => policy.relock_on = Some(list(option_value(parser, name, "a list")?)),
            "--prompt" => policy.prompt = Some(option_value(parser, name, "a prompter")?),
            "--burst" => policy.burst = Some(true),
            "--no-burst" => policy.burst = Some(false),
            "--sign-session" => {
                policy.sign_session = Some(option_value(parser, name, "a time or off")?);
            }
            // Repeated or a comma list; `max-retain` and `relock-on` as the options name them.
            _ => self.reset.extend(
                list(option_value(parser, name, "a policy setting")?)
                    .into_iter()
                    .map(|setting| setting.replace('-', "_")),
            ),
        }
        Ok(())
    }
}

/// `vault edit <item> --type ssh-key`: the name, notes, folder and policy of an SSH key
/// item, from the write options and the policy options. `all_words` are the words as typed,
/// for errors.
pub(super) fn ssh_key_edit_command(
    write: WriteOptions,
    key: SshKeyOptions,
    item: &str,
    all_words: &[String],
) -> Result<Command, String> {
    write.refuse_others(
        &["--name", "--notes", "--folder", "--no-folder", "--secrets-stdin"],
        all_words,
    )?;
    let secrets_stdin = write.secrets_stdin(None)?;
    let changes = VaultSshKeyChanges {
        name: write.name,
        notes: write.notes,
        folder: write.folder,
        policy: key.policy,
        reset_policy: key.reset,
    };
    if changes == VaultSshKeyChanges::default() && write.asked.is_empty() {
        return Err(format!(
            "(vault edit {item} --type ssh-key): expected a field to change, such as --gate, \
             --reset-policy or --name | received: none"
        ));
    }
    Ok(Command::VaultEditItem {
        item: item.to_owned(),
        changes: ItemChanges::SshKey(changes),
        asked: write.asked,
        secrets_stdin,
    })
}

/// `ssh add <file>` with its options: the name, and the gate, retention and origins.
pub(super) fn add_command(
    file: String,
    allow_unencrypted: bool,
    write: WriteOptions,
    key: SshKeyOptions,
    all_words: &[String],
) -> Result<Command, String> {
    write.refuse_others(&["--name"], all_words)?;
    let others =
        key.given.iter().find(|option| !["--gate", "--retain", "--origins"].contains(option));
    if let Some(option) = others {
        return Err(option_misplaced(option, "ssh new, ssh import or vault edit", all_words));
    }
    Ok(Command::SshAdd(KeyFileToAdd {
        file,
        name: write.name,
        gate: key.policy.gate,
        retain: key.policy.retain,
        origins: key.policy.origins.unwrap_or_default(),
        allow_unencrypted,
    }))
}

/// `ssh new` or `ssh import`, from `words`, the write options and the key options.
/// `all_words` are the words as typed, for errors.
pub(super) fn ssh_key_command(
    write: WriteOptions,
    key: SshKeyOptions,
    words: &[&str],
    all_words: &[String],
) -> Result<Command, String> {
    if key.given.contains(&"--reset-policy") {
        return Err(option_misplaced("--reset-policy", "vault edit --type ssh-key", all_words));
    }
    let favorite = write.favorite.unwrap_or(false);
    // A key's notes are not typed later: only the vault commands ask for secrets.
    if write.asked.contains(&AskedSecret::Notes) {
        return Err(format!(
            "(--notes): expected --notes=<text> or --notes <text> | received: --notes alone, \
             which only vault add and vault edit type at the terminal, with {}",
            command_words(all_words).0
        ));
    }
    match words {
        ["ssh", "import", file] => {
            write.refuse_others(&["--name", "--notes", "--favorite", "--folder"], all_words)?;
            if key.algorithm.is_some() {
                return Err("(--type): expected it with ssh new | received: it with ssh import, \
                            where the file says the type"
                    .to_owned());
            }
            Ok(Command::SshImport {
                file: (*file).to_owned(),
                name: write.name,
                notes: write.notes,
                favorite,
                policy: key.policy,
                folder: write.folder,
            })
        }
        // `ssh new <name>`.
        [_, _, name, ..] => {
            write.refuse_others(&["--notes", "--favorite", "--folder"], all_words)?;
            let algorithm = key.algorithm.unwrap_or_else(|| "ed25519".to_owned());
            Ok(Command::SshNew {
                key: VaultNewSshKey {
                    name: (*name).to_owned(),
                    material: SshKeyMaterial::Generate { algorithm },
                    notes: write.notes,
                    favorite,
                    policy: key.policy,
                    folder: write.folder,
                },
            })
        }
        _ => Err(command_error(all_words, None)),
    }
}

/// The `--for` of `ssh unlock`, checked here so a typo is a usage error: a retention of
/// the configuration, except `never`, which would unlock nothing.
pub(super) fn keep_for_time(text: &str) -> Result<String, String> {
    match text.parse::<Retention>() {
        Ok(Retention::Never) | Err(_) => Err(format!(
            "(--for): expected a time such as 15m or 8h, or session | received: {text:?}"
        )),
        Ok(retention) => Ok(retention.to_string()),
    }
}

#[cfg(test)]
mod tests;
