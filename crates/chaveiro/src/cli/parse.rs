// SPDX-License-Identifier: GPL-3.0-or-later

//! From the words and options typed to a [`Command`], or the error that names what was
//! expected.

use std::ffi::OsString;

use chaveiro_core::config::UpdateChannel;
use chaveiro_proto::{KeepassSettingsChanges, SshEnclaveAccess, VaultMergePick};
use lexopt::prelude::*;

use super::item_options::{WriteOptions, bare_secret_error, write_command, write_option_commands};
use super::options::{
    SettingsOptions, TransferOptions, keepass_change_key, option_misplaced, option_value,
    parse_column, parse_keep,
};
use super::ssh_key_options::{
    SshKeyOptions, add_command, keep_for_time, ssh_key_command, ssh_key_edit_command,
};
use super::{
    AskedSecret, AutostartAction, Command, DEFAULT_LOG_LINES, DEFAULT_VAULT_FIELD, KeysFormat,
    QuickUnlockAction, UpdateAction, WslAction,
};
use crate::command_table::{
    Expected, command_words, commands_that, every_command, expected_after, one_of,
};

/// What `ssh setup` or `browser setup` does: `on_apply` with `--apply`, `on_undo` with
/// `--undo`, `shown` with neither.
fn setup_command(
    (apply, undo, yes): (bool, bool, bool),
    on_apply: Command,
    on_undo: Command,
    shown: Command,
) -> Result<Command, String> {
    match (apply, undo) {
        (true, true) => Err("(--apply, --undo): expected one of them | received: both".to_owned()),
        (true, false) => Ok(on_apply),
        (false, true) => Ok(on_undo),
        (false, false) if yes => {
            Err("(--yes): expected it with --apply or --undo | received: it without".to_owned())
        }
        (false, false) => Ok(shown),
    }
}

/// The number of a history version in `word`, counted from 1 as `vault history` lists them.
fn version_number(command: &str, word: &str) -> Result<u32, String> {
    match word.parse::<u32>() {
        Ok(number) if number >= 1 => Ok(number),
        // The word is not quoted back: it was given where a number goes, and may be anything.
        _ => Err(format!(
            "({command}): expected a version number from 1, as `chaveiro vault history` lists \
             them | received: a word that is not one"
        )),
    }
}

/// The error for `words`, which name no command in the shape it takes. `bare_secret` is
/// the last secret asked for by an option given without its value: a word left over was
/// then most likely that value.
pub(super) fn command_error(words: &[String], bare_secret: Option<&AskedSecret>) -> String {
    let (command, rest) = command_words(words);
    if command.is_empty() {
        return format!(
            "(command): expected {} | received: an unknown command{}",
            every_command(),
            match words.len() {
                0 => String::new(),
                1 => " of 1 word".to_owned(),
                count => format!(" of {count} words"),
            }
        );
    }
    let expected = match expected_after(&command) {
        Expected::Subcommand(names) if rest > 0 => {
            return format!(
                "({command}): expected {} | received: {rest} more {} no command",
                one_of(&names),
                if rest == 1 { "word that names" } else { "words that name" }
            );
        }
        Expected::Subcommand(names) => one_of(&names),
        Expected::Arguments(arguments) => arguments.to_owned(),
        Expected::Nothing => "nothing after it".to_owned(),
    };
    if rest == 0 {
        return format!("({command}): expected {expected} | received: none");
    }
    let hint = match bare_secret {
        Some(secret) => format!(
            "; {} is typed after {} alone, or read with {}",
            secret.what(),
            secret.bare_form(),
            secret.stdin_form()
        ),
        None => "; options that carry a value take it as --option=value".to_owned(),
    };
    format!(
        "({command}): expected {expected} | received: {rest} more argument{}{hint}",
        if rest == 1 { "" } else { "s" },
    )
}

/// What the user typed: the command, and the vault `--vault` names for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    /// What to do.
    pub command: Command,
    /// The vault the command acts on, by its name in the configuration. `None` for the
    /// default vault: the one called `default`, or the only one.
    pub vault: Option<String>,
    /// `--json`: print the answer as JSON. Only true for a command that has a JSON form.
    pub json: bool,
}

/// Parses the arguments after the program name into the command alone; see
/// [`parse_invocation`] for the vault it names.
///
/// # Errors
///
/// As [`parse_invocation`].
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    parse_invocation(arguments).map(|invocation| invocation.command)
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// A message naming the argument that was not understood and what was expected.
pub fn parse_invocation(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Invocation, String> {
    let mut vault: Option<String> = None;
    let mut parser = lexopt::Parser::from_args(arguments);
    let mut words: Vec<String> = Vec::new();
    let (mut json, mut public, mut accept_kdf_change, mut api_key) = (false, false, false, false);
    let mut sso = false;
    let (mut force, mut ansi_code_page) = (false, false);
    let mut output: Option<String> = None;
    let mut lines: Option<u32> = None;
    let mut keep_for: Option<String> = None;
    let mut update_channel: Option<UpdateChannel> = None;
    let mut write = WriteOptions::default();
    let mut ssh_key = SshKeyOptions::default();
    let mut settings = SettingsOptions::default();

    // Set right after a bare secret option such as `--totp`: a word there is most likely
    // the secret, meant as its value, and is refused without being shown.
    let mut after_bare_secret: Option<AskedSecret> = None;
    // The last secret asked for by an option given bare, for the hint of a word left over.
    let mut last_bare_secret: Option<AskedSecret> = None;
    let mut trash = false;
    let mut in_notes = false;
    let mut yes = false;
    let (mut apply, mut undo) = (false, false);
    let mut signing_key: Option<String> = None;
    let (mut copy, mut show) = (false, false);
    let mut env: Vec<String> = Vec::new();
    let mut env_files: Vec<String> = Vec::new();
    let mut program: Vec<OsString> = Vec::new();
    let mut key_file: Option<String> = None;
    let mut save = false;
    let mut move_to: Option<String> = None;
    let mut move_into: Option<String> = None;
    let mut keeps: Vec<VaultMergePick> = Vec::new();
    let mut top_level = false;
    let mut transfer = TransferOptions::default();
    let (mut no_key_file, mut keep_password) = (false, false);
    // `--source` of `ssh new`, `--pin` for a TPM key and `--access` for a Secure Enclave key.
    let mut source: Option<String> = None;
    let mut pin = false;
    let mut allow_unencrypted = false;
    let mut access: Option<SshEnclaveAccess> = None;
    loop {
        // What follows `--` of `run` is the program's own, options and all.
        if words.first().is_some_and(|word| word == "run")
            && let Some(mut raw) = parser.try_raw_args()
            && raw.peek().is_some_and(|next| next == "--")
        {
            let _ = raw.next();
            program.extend(raw);
            break;
        }
        let next = parser.next().map_err(|error| match error {
            // A flag given as `--password=<value>`: lexopt's own message repeats the value.
            lexopt::Error::UnexpectedValue { option, .. } => format!(
                "({option}): expected it without a value | received: a value on the command \
                 line, not shown here"
            ),
            other => other.to_string(),
        })?;
        let Some(argument) = next else { break };
        if let Some(secret) = &after_bare_secret
            && matches!(argument, Value(_))
        {
            return Err(bare_secret_error(secret));
        }
        after_bare_secret = None;
        if let Long(long) = argument
            && let Some(name) = WriteOptions::named(long)
        {
            write.take(name, &mut parser)?;
            // Whatever option asked for a secret to type, the word after it is suspect.
            if let Some(secret) = write.just_asked.take() {
                after_bare_secret = Some(secret.clone());
                last_bare_secret = Some(secret);
            }
            continue;
        }
        if let Long(long) = argument
            && let Some(name) = SshKeyOptions::named(long)
        {
            ssh_key.take(name, &mut parser)?;
            continue;
        }
        if let Long(long) = argument
            && let Some(name) = SettingsOptions::named(long)
        {
            settings.take(name, &mut parser)?;
            continue;
        }
        match argument {
            Short('h') | Long("help") => {
                return Ok(Invocation { command: Command::Help, vault: None, json: false });
            }
            Short('V') | Long("version") => {
                return Ok(Invocation { command: Command::Version, vault: None, json: false });
            }
            Long("json") => json = true,
            Long("public") => public = true,
            Long("accept-kdf-change") => accept_kdf_change = true,
            Long("api-key") => api_key = true,
            Long("sso") => sso = true,
            Long("force") => force = true,
            Long("ansi-code-page") => ansi_code_page = true,
            Long("trash") => trash = true,
            Long("in-notes") => in_notes = true,
            Long("yes") => yes = true,
            Long("apply") => apply = true,
            Long("undo") => undo = true,
            Long("signing-key") => {
                signing_key =
                    Some(option_value(&mut parser, "--signing-key", "a served key's name")?);
            }
            Long("copy") => copy = true,
            Long("env") => {
                let spec = option_value(&mut parser, "--env", "NAME=<item>/<field>")?;
                crate::program_launch::parse_env_spec(&spec, "--env")?;
                env.push(spec);
            }
            Long("env-file") => {
                env_files.push(option_value(&mut parser, "--env-file", "a file")?);
            }
            Long("show") => show = true,
            Long("output") => output = Some(option_value(&mut parser, "--output", "a file")?),
            Long("key-file") => key_file = Some(option_value(&mut parser, "--key-file", "a file")?),
            Long("no-key-file") => no_key_file = true,
            Long("save") => save = true,
            Long("to") => {
                let name = option_value(&mut parser, "--to", "a vault's name")?;
                if name.is_empty() {
                    return Err("(--to): expected the name of the vault the item goes to, such \
                                as work | received: an empty name"
                        .to_owned());
                }
                move_to = Some(name);
            }
            Long("into") => {
                let folder = option_value(&mut parser, "--into", "a folder's path or an item")?;
                if folder.trim_matches('/').is_empty() {
                    return Err("(--into): expected the path of the folder the folder goes \
                                into, such as Work, or the item vault move merges into | \
                                received: an empty name; vault folder move --top-level moves a \
                                folder out of every folder"
                        .to_owned());
                }
                move_into = Some(folder);
            }
            Long("keep") => {
                let text = option_value(&mut parser, "--keep", "field=source|target|both")?;
                keeps.push(parse_keep(&text)?);
            }
            Long("top-level") => top_level = true,
            Long("format") => {
                transfer.format =
                    Some(option_value(&mut parser, "--format", "bitwarden-json, csv or keepass")?);
            }
            Long("column") => {
                let text = option_value(&mut parser, "--column", "field=header")?;
                transfer.columns.push(parse_column(&text)?);
            }
            Long("duplicates") => transfer.duplicates = true,
            Long("unencrypted") => transfer.unencrypted = true,
            Long("dry-run") => transfer.dry_run = true,
            Long("keep-password") => keep_password = true,
            Long("source") => {
                let value = option_value(&mut parser, "--source", "vault, tpm or secure-enclave")?;
                if !matches!(value.as_str(), "vault" | "tpm" | "secure-enclave") {
                    return Err(format!(
                        "(--source): expected vault | tpm | secure-enclave | received: {value:?}"
                    ));
                }
                source = Some(value);
            }
            Long("pin") => pin = true,
            Long("allow-unencrypted") => allow_unencrypted = true,
            Long("access") => {
                let value = option_value(&mut parser, "--access", "presence or biometry")?;
                access = Some(match value.as_str() {
                    "presence" => SshEnclaveAccess::Presence,
                    "biometry" => SshEnclaveAccess::Biometry,
                    _ => {
                        return Err(format!(
                            "(--access): expected presence | biometry | received: {value:?}"
                        ));
                    }
                });
            }
            Long("vault") => {
                let name = option_value(&mut parser, "--vault", "a vault's name")?;
                if name.is_empty() {
                    return Err("(--vault): expected the name of a vault, such as work | \
                                received: an empty name"
                        .to_owned());
                }
                vault = Some(name);
            }
            Short('n') | Long("lines") => {
                let value = parser.value().map_err(|_| {
                    "(--lines): expected a number after it | received: nothing".to_owned()
                })?;
                let text = value.to_string_lossy();
                lines = Some(text.parse().ok().filter(|lines| *lines > 0).ok_or_else(|| {
                    format!("(--lines): expected a number from 1 up | received: {text:?}")
                })?);
            }
            Long("channel") => {
                let value = parser.value().map_err(|_| {
                    "(--channel): expected stable or beta after it | received: nothing".to_owned()
                })?;
                update_channel = Some(
                    value
                        .to_string_lossy()
                        .parse()
                        .map_err(|error: String| format!("(--channel): {error}"))?,
                );
            }
            Long("for") => {
                let value = parser.value().map_err(|_| {
                    "(--for): expected a time after it | received: nothing".to_owned()
                })?;
                keep_for = Some(keep_for_time(&value.to_string_lossy())?);
            }
            // Read lossily, a path would name another file. The word is not quoted back: it
            // may be a secret.
            Value(word) => words.push(word.into_string().map_err(|_| {
                "(argument): expected text | received: a word that is not UTF-8, not shown here"
                    .to_owned()
            })?),
            Short(_) | Long(_) => {
                return Err(format!(
                    "(option): expected --json | --vault <name> | --public | --lines <n> | --channel <stable | beta> | --for <time> | --accept-kdf-change | --api-key | --sso | --force | --ansi-code-page | --trash | --in-notes | --yes | --copy | --show | --output <file> | --key-file <file> | --no-key-file | --keep-password | --save | --source <vault | tpm | secure-enclave> | --pin | --access <presence | biometry> | --allow-unencrypted | --apply | --undo | --signing-key <name> | --version | --help, or one of vault add, edit and generate, or ssh new and import (see --help) | received: {}",
                    argument.unexpected()
                ));
            }
        }
    }

    let words_borrowed: Vec<&str> = words.iter().map(String::as_str).collect();
    let command = match words_borrowed.as_slice() {
        [] | ["help"] => Command::Help,
        ["status"] => Command::Status,
        // `ssh status` is the name the key list had in early notes; both work.
        ["ssh"] | ["ssh", "keys" | "status"] => Command::SshKeys {
            format: match (json, public) {
                (true, true) => {
                    return Err("(--json, --public): expected one output format | received: both"
                        .to_owned());
                }
                (true, false) => KeysFormat::Json,
                (false, true) => KeysFormat::Public,
                (false, false) => KeysFormat::Table,
            },
        },
        ["ssh", "lock"] => Command::SshLock { key: None },
        ["ssh", "lock", key] => Command::SshLock { key: Some((*key).to_owned()) },
        ["ssh", "unlock", key] => {
            Command::SshUnlock { key: (*key).to_owned(), keep_for: keep_for.clone() }
        }
        // Made in the TPM or the Secure Enclave and written to the configuration file: none
        // of the options of a key saved in a vault apply. A TPM key's PIN is typed in the
        // agent's dialog, never here; of a Secure Enclave key only the access control is a
        // choice.
        ["ssh", "new", name] if matches!(source.as_deref(), Some("tpm" | "secure-enclave")) => {
            if let Some(option) = ssh_key.given.first() {
                return Err(option_misplaced(
                    option,
                    "ssh new for a key in a vault, ssh import or vault edit --type ssh-key",
                    &words,
                ));
            }
            write.refuse_others(&[], &words)?;
            let name = (*name).to_owned();
            if source.as_deref() == Some("tpm") {
                Command::SshTpmNew { name, pin }
            } else {
                let access = access.unwrap_or(SshEnclaveAccess::Presence);
                Command::SshEnclaveNew { name, access }
            }
        }
        ["browser", "setup"] => setup_command(
            (apply, undo, yes),
            Command::BrowserSetupApply { yes },
            Command::BrowserSetupUndo { yes },
            Command::BrowserSetup,
        )?,
        ["browser", "list"] => Command::BrowserList,
        ["browser", "revoke", profile] => Command::BrowserRevoke { profile: (*profile).to_owned() },
        ["ssh", "rm", name] => Command::SshTpmRemove { name: (*name).to_owned() },
        ["ssh", "add", file] => {
            let (write, key) = (std::mem::take(&mut write), std::mem::take(&mut ssh_key));
            add_command((*file).to_owned(), allow_unencrypted, write, key, &words)?
        }
        ["ssh", "new" | "import", _] => ssh_key_command(
            std::mem::take(&mut write),
            std::mem::take(&mut ssh_key),
            &words_borrowed,
            &words,
        )?,
        ["ssh", "setup"] if signing_key.is_some() && !apply => {
            return Err(
                "(--signing-key): expected it with ssh setup --apply | received: it without"
                    .to_owned(),
            );
        }
        ["ssh", "setup"] => setup_command(
            (apply, undo, yes),
            Command::SshSetupApply { yes, signing_key: signing_key.take() },
            Command::SshSetupUndo { yes },
            Command::SshSetup,
        )?,
        ["vault"] | ["vault", "status"] => Command::VaultStatus,
        ["vault", "unlock"] => Command::VaultUnlock,
        ["vault", "lock"] => Command::VaultLock,
        ["vault", "login", ..] if api_key && sso => {
            return Err(
                "(vault login): expected one of --api-key | --sso | received: both".to_owned()
            );
        }
        ["vault", "login"] if sso => {
            Command::VaultLoginSso { organization: None, accept_kdf_change }
        }
        ["vault", "login", organization] if sso => Command::VaultLoginSso {
            organization: Some((*organization).to_owned()),
            accept_kdf_change,
        },
        ["vault", "login"] if api_key => Command::VaultLoginApiKey { accept_kdf_change },
        ["vault", "login"] => Command::VaultLogin { email: None, accept_kdf_change },
        // The key names the account; an email beside it could only disagree.
        ["vault", "login", _] if api_key => {
            return Err("(vault login --api-key): expected no email, the key names the account | \
                 received: an email"
                .to_owned());
        }
        ["vault", "login", email] => {
            Command::VaultLogin { email: Some((*email).to_owned()), accept_kdf_change }
        }
        ["vault", "logout"] => Command::VaultLogout,
        ["vault", "sync"] => Command::VaultSync,
        ["vault", "approve"] => Command::VaultApproveSource,
        // The vault by name, as with `--vault`; the two cannot name different ones.
        ["vault", "approve", name] => {
            if vault.as_deref().is_some_and(|given| given != *name) {
                return Err(format!(
                    "(vault approve): expected one vault, named once | received: {name:?} and \
                     --vault {:?}",
                    vault.as_deref().unwrap_or_default()
                ));
            }
            vault = Some((*name).to_owned());
            Command::VaultApproveSource
        }
        ["vault", "quick-unlock"] | ["vault", "quick-unlock", "status"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Status)
        }
        ["vault", "quick-unlock", "enable"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Enable { yes })
        }
        ["vault", "quick-unlock", "disable"] => {
            Command::VaultQuickUnlock(QuickUnlockAction::Disable)
        }
        ["vault", "list"] => {
            Command::VaultList { search: None, in_notes, trash, folder: write.take_folder_filter() }
        }
        ["vault", "list", search] => Command::VaultList {
            search: Some((*search).to_owned()),
            in_notes,
            trash,
            folder: write.take_folder_filter(),
        },
        ["vault", "get", item] => vault_get(item, DEFAULT_VAULT_FIELD, json, copy, show)?,
        ["vault", "get", item, field] => vault_get(item, field, json, copy, show)?,
        ["git-credential", operation] => {
            Command::GitCredential { operation: (*operation).to_owned() }
        }
        ["run", ..] => {
            if words.len() > 1 || program.is_empty() {
                return Err(
                    "(run): expected --env or --env-file, then -- and the program with its \
                            arguments | received: no program after --"
                        .to_owned(),
                );
            }
            if env.is_empty() && env_files.is_empty() {
                return Err("(run): expected --env NAME=<item>/<field> or --env-file <file> | \
                            received: neither"
                    .to_owned());
            }
            Command::Run {
                env: std::mem::take(&mut env),
                env_files: std::mem::take(&mut env_files),
                program: std::mem::take(&mut program),
            }
        }
        ["vault", "add" | "edit", item] => {
            // `--type` names the kind of item here, and the kind of key for `ssh new`.
            let item_type = ssh_key.take_item_type();
            if item_type.as_deref() == Some("ssh-key") {
                if words_borrowed.get(1) == Some(&"add") {
                    return Err("(vault add --type ssh-key): expected ssh new <name> or ssh \
                                import <file>, which make the key | received: vault add"
                        .to_owned());
                }
                ssh_key_edit_command(
                    std::mem::take(&mut write),
                    std::mem::take(&mut ssh_key),
                    item,
                    &words,
                )?
            } else {
                write_command(
                    std::mem::take(&mut write),
                    item_type.as_deref(),
                    &words_borrowed,
                    &words,
                )?
            }
        }
        ["vault", "generate"] => {
            write_command(std::mem::take(&mut write), None, &words_borrowed, &words)?
        }
        ["vault", "keepass", "create", path] => Command::VaultKeepassCreate {
            path: (*path).to_owned(),
            key_file: key_file.take(),
            save: std::mem::take(&mut save),
        },
        ["vault", "keepass", "settings"] => {
            write.refuse_others(&["--name"], &words)?;
            let mut changes = std::mem::take(&mut settings.changes);
            changes.name = write.name.take();
            // The options were taken: left alone they would be refused below.
            settings.given.clear();
            write.given.clear();
            if changes == KeepassSettingsChanges::default() {
                Command::VaultKeepassSettings
            } else {
                Command::VaultKeepassSettingsSet { changes }
            }
        }
        ["vault", "keepass", "change-key"] => {
            keepass_change_key(key_file.take(), no_key_file, keep_password)?
        }
        ["vault", "import", file] => std::mem::take(&mut transfer).into_import(file)?,
        ["vault", "export", file] => std::mem::take(&mut transfer).into_export(file)?,
        ["vault", "rm", item] => Command::VaultRm { item: (*item).to_owned() },
        ["vault", "move", item] => match move_to.take() {
            Some(to) => {
                let into = move_into.take();
                if into.is_none() && !keeps.is_empty() {
                    return Err(format!(
                        "(--keep): expected it with --into <item>, the item of {to:?} to merge \
                         into | received: --keep without --into"
                    ));
                }
                Command::VaultMove {
                    item: (*item).to_owned(),
                    to,
                    into,
                    keep: std::mem::take(&mut keeps),
                }
            }
            None => {
                return Err(format!(
                    "(vault move {item}): expected --to <vault>, the vault the item goes to | \
                     received: none"
                ));
            }
        },
        ["vault", "restore", item] => Command::VaultRestore { item: (*item).to_owned() },
        ["vault", "folder", "list"] => Command::VaultFolderList { trash },
        ["vault", "folder", "create", name] => {
            Command::VaultFolderCreate { name: (*name).to_owned(), into: move_into.take() }
        }
        ["vault", "folder", "rename", folder, name] => {
            Command::VaultFolderRename { folder: (*folder).to_owned(), name: (*name).to_owned() }
        }
        ["vault", "folder", "move", folder] => match (move_into.take(), top_level) {
            (Some(_), true) => {
                return Err("(vault folder move): expected --into <folder> or --top-level | \
                            received: both"
                    .to_owned());
            }
            (Some(into), false) => {
                Command::VaultFolderMove { folder: (*folder).to_owned(), into: Some(into) }
            }
            (None, true) => {
                top_level = false;
                Command::VaultFolderMove { folder: (*folder).to_owned(), into: None }
            }
            (None, false) => {
                return Err("(vault folder move): expected --into <folder>, or --top-level for \
                            the top level | received: neither"
                    .to_owned());
            }
        },
        ["vault", "folder", "remove", folder] => {
            Command::VaultFolderRemove { folder: (*folder).to_owned() }
        }
        ["vault", "folder", "restore", folder] => {
            Command::VaultFolderRestore { folder: (*folder).to_owned() }
        }
        ["vault", "trash", "empty"] => Command::VaultTrashEmpty,
        ["vault", "attachment", "get", item, attachment] => Command::VaultAttachmentGet {
            item: (*item).to_owned(),
            attachment: (*attachment).to_owned(),
            output: output.clone().ok_or_else(|| {
                "(vault attachment get): expected --output <file> | received: none".to_owned()
            })?,
            force,
        },
        ["vault", "trash", "delete", item] => {
            Command::VaultTrashDelete { item: (*item).to_owned() }
        }
        ["vault", "history", "restore", item, number] => Command::VaultHistoryRestore {
            item: (*item).to_owned(),
            number: version_number("vault history restore", number)?,
        },
        ["vault", "history", "remove", item] => {
            Command::VaultHistoryRemove { item: (*item).to_owned(), number: None }
        }
        ["vault", "history", "remove", item, number] => Command::VaultHistoryRemove {
            item: (*item).to_owned(),
            number: Some(version_number("vault history remove", number)?),
        },
        // An item named like one of the words above is given by its id.
        ["vault", "history", "show", item, number] => {
            vault_history_show(item, number, json, copy, show)?
        }
        ["vault", "history", item] if !matches!(*item, "restore" | "remove" | "show") => {
            Command::VaultHistory { item: (*item).to_owned() }
        }
        ["gui"] => Command::Gui,
        ["log"] => Command::Log { lines: lines.unwrap_or(DEFAULT_LOG_LINES) },
        ["reload"] => Command::Reload,
        ["stop"] if force => Command::ForceStop { ansi_code_page },
        ["stop"] => Command::Stop,
        ["autostart"] => Command::Autostart(AutostartAction::Status),
        ["autostart", "enable"] => Command::Autostart(AutostartAction::Enable),
        ["autostart", "disable"] => Command::Autostart(AutostartAction::Disable),
        ["wsl", action @ ("install" | "status" | "uninstall"), rest @ ..] if rest.len() <= 1 => {
            let distribution = rest.first().map(|name| (*name).to_owned());
            Command::Wsl(match *action {
                "install" => WslAction::Install { distribution },
                "status" => WslAction::Status { distribution },
                _ => WslAction::Uninstall { distribution },
            })
        }
        ["update", "check"] => {
            Command::Update { action: UpdateAction::Check { channel: update_channel.take() } }
        }
        ["update", "stage"] => Command::Update { action: UpdateAction::Stage },
        ["update", "apply"] => Command::Update { action: UpdateAction::Apply { yes } },
        _ => {
            return Err(command_error(&words, last_bare_secret.as_ref()));
        }
    };

    let row = command.row();
    if json && !row.takes_json {
        let belongs_to = one_of(&commands_that(|row| row.takes_json));
        return Err(option_misplaced("--json", &belongs_to, &words));
    }
    // An option that the command ignores is a mistake worth saying, not swallowing.
    let makes_a_key = matches!(
        command,
        Command::SshNew { .. } | Command::SshTpmNew { .. } | Command::SshEnclaveNew { .. }
    );
    let changes_key = matches!(command, Command::VaultKeepassChangeKey { .. });
    let force_stops = matches!(command, Command::ForceStop { .. });
    let takes_yes = matches!(
        command,
        Command::VaultQuickUnlock(QuickUnlockAction::Enable { .. })
            | Command::Update { action: UpdateAction::Apply { .. } }
            | Command::SshSetupApply { .. }
            | Command::SshSetupUndo { .. }
            | Command::BrowserSetupApply { .. }
            | Command::BrowserSetupUndo { .. }
    );
    let sets_up = matches!(
        command,
        Command::SshSetupApply { .. }
            | Command::SshSetupUndo { .. }
            | Command::BrowserSetupApply { .. }
            | Command::BrowserSetupUndo { .. }
    );
    // Each option the command does not take, with where it belongs. The first one is
    // reported. The arms above took what they use of `--into`, `--top-level`, `--to`,
    // `--keep`, `--key-file`, `--channel`, the settings and the write options, so one
    // still held was given to another command.
    let misplaced: [Option<(&str, &str)>; 36] = [
        move_into
            .is_some()
            .then_some(("--into", "vault folder create, vault folder move or vault move")),
        top_level.then_some(("--top-level", "vault folder move")),
        transfer.given().next(),
        move_to.is_some().then_some(("--to", "vault move")),
        (!keeps.is_empty()).then_some(("--keep", "vault move")),
        key_file
            .is_some()
            .then_some(("--key-file", "vault keepass create or vault keepass change-key")),
        (no_key_file && !changes_key).then_some(("--no-key-file", "vault keepass change-key")),
        save.then_some(("--save", "vault keepass create")),
        (keep_password && !changes_key).then_some(("--keep-password", "vault keepass change-key")),
        settings.given.first().map(|option| (*option, "vault keepass settings")),
        write.given.first().map(|option| (*option, write_option_commands(option))),
        ssh_key.given.first().map(|option| {
            let commands = match *option {
                "--type" => "ssh new, vault add or vault edit",
                "--reset-policy" => "vault edit --type ssh-key",
                _ => "ssh new, ssh import or vault edit --type ssh-key",
            };
            (*option, commands)
        }),
        // `--source vault` is the default and goes with the commands that make a key in a
        // vault.
        (source.is_some() && !makes_a_key).then_some(("--source", "ssh new")),
        (access.is_some() && !matches!(command, Command::SshEnclaveNew { .. }))
            .then_some(("--access", "ssh new --source secure-enclave")),
        (allow_unencrypted && !matches!(command, Command::SshAdd(_)))
            .then_some(("--allow-unencrypted", "ssh add")),
        (pin && !matches!(command, Command::SshTpmNew { .. }))
            .then_some(("--pin", "ssh new --source tpm")),
        (trash && !matches!(command, Command::VaultList { .. } | Command::VaultFolderList { .. }))
            .then_some(("--trash", "vault list or vault folder list")),
        (in_notes && !matches!(command, Command::VaultList { search: Some(_), trash: false, .. }))
            .then_some(("--in-notes", "vault list <search>, without --trash")),
        (public && !matches!(command, Command::SshKeys { .. })).then_some(("--public", "ssh keys")),
        (lines.is_some() && !matches!(command, Command::Log { .. })).then_some(("--lines", "log")),
        (accept_kdf_change
            && !matches!(
                command,
                Command::VaultLogin { .. }
                    | Command::VaultLoginApiKey { .. }
                    | Command::VaultLoginSso { .. }
            ))
        .then_some(("--accept-kdf-change", "vault login")),
        (api_key && !matches!(command, Command::VaultLoginApiKey { .. }))
            .then_some(("--api-key", "vault login")),
        (sso && !matches!(command, Command::VaultLoginSso { .. }))
            .then_some(("--sso", "vault login")),
        update_channel.is_some().then_some(("--channel", "update check")),
        (keep_for.is_some() && !matches!(command, Command::SshUnlock { .. }))
            .then_some(("--for", "ssh unlock")),
        (force && !force_stops && !matches!(command, Command::VaultAttachmentGet { .. }))
            .then_some(("--force", "stop or vault attachment get")),
        (output.is_some() && !matches!(command, Command::VaultAttachmentGet { .. }))
            .then_some(("--output", "vault attachment get")),
        (ansi_code_page && !force_stops).then_some(("--ansi-code-page", "stop --force")),
        (yes && !takes_yes).then_some((
            "--yes",
            "vault quick-unlock enable, update apply, or ssh setup or browser setup with --apply \
             or --undo",
        )),
        (apply && !sets_up).then_some(("--apply", "ssh setup or browser setup")),
        (undo && !sets_up).then_some(("--undo", "ssh setup or browser setup")),
        signing_key.is_some().then_some(("--signing-key", "ssh setup --apply")),
        (copy && !matches!(command, Command::VaultGet { .. })).then_some(("--copy", "vault get")),
        (show && !matches!(command, Command::VaultGet { .. })).then_some(("--show", "vault get")),
        (!env.is_empty()).then_some(("--env", "run")),
        (!env_files.is_empty()).then_some(("--env-file", "run")),
    ];
    if let Some((option, belongs_to)) = misplaced.into_iter().flatten().next() {
        return Err(option_misplaced(option, belongs_to, &words));
    }
    if vault.is_some() && !row.takes_vault {
        let belongs_to = one_of(&commands_that(|row| row.takes_vault));
        return Err(option_misplaced("--vault", &belongs_to, &words));
    }
    Ok(Invocation { command, vault, json })
}

/// `vault get <item> <field>` with its options. `--copy` puts the value on the clipboard, so
/// it takes neither `--json` nor `--show`, which are about printing.
fn vault_get(
    item: &str,
    field: &str,
    json: bool,
    copy: bool,
    show: bool,
) -> Result<Command, String> {
    if copy && (json || show) {
        return Err(format!(
            "(--copy, {}): expected one way to release the field | received: both",
            if json { "--json" } else { "--show" }
        ));
    }
    let (item, field) = (item.to_owned(), field.to_owned());
    Ok(Command::VaultGet { item, field, copy, show, previous: None })
}

/// `vault history show`: one entry of the password history, released as `vault get`
/// releases a password.
fn vault_history_show(
    item: &str,
    number: &str,
    json: bool,
    copy: bool,
    show: bool,
) -> Result<Command, String> {
    let number = version_number("vault history show", number)?;
    let Command::VaultGet { item, field, copy, show, .. } =
        vault_get(item, DEFAULT_VAULT_FIELD, json, copy, show)?
    else {
        unreachable!("vault_get makes a VaultGet");
    };
    Ok(Command::VaultGet { item, field, copy, show, previous: Some(number) })
}

#[cfg(test)]
mod tests;
