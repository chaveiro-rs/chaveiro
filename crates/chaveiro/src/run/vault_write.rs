// SPDX-License-Identifier: GPL-3.0-or-later

//! Writing to the vault: the secrets a write asks for, its request and its answer.

use std::io::{Read, Write};

use chaveiro_i18n::tr;
use chaveiro_passgen as generator;
use chaveiro_proto::{
    Client, PasswordRules, Request, Response, SecretText, VaultCustomField, VaultLogin,
    VaultNewItem, VaultState,
};
use zeroize::Zeroizing;

use super::capabilities::{check_knows_request, check_orders_fields, check_takes_folders};
use super::transfer::{MoveTarget, import_into_vault, move_in_vault};
use super::vault_access::vault_status;
use super::{Failure, TerminalAnswerer, absolute_file, printed, send, the_dialog_asks};
use crate::cli::{AskedSecret, Command, ItemChanges, ItemPlace, NewItem, PasswordSource};
use crate::command_table::Route;
use crate::offers::VaultOffers;
use crate::render;

/// What `chaveiro vault add`, `edit` and `rm` say while the agent's dialog is open.
#[must_use]
pub fn write_notice() -> &'static str {
    tr!("Approve the change in the chaveiro dialog.")
}

/// A new random password made to `rules`, here: `vault generate` needs no agent.
///
/// # Errors
/// [`Failure::PasswordInput`] for rules no password can meet, saying which.
pub fn generate_password(rules: &PasswordRules) -> Result<Zeroizing<String>, Failure> {
    let rules = generator::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    };
    generator::generate_password(&rules, &mut rand_core::UnwrapErr(getrandom::SysRng))
        .map_err(|error| Failure::PasswordInput(error.to_string()))
}

/// `password` and a newline, in a buffer that is wiped and never grows.
#[must_use]
pub fn secret_line(password: &str) -> Zeroizing<String> {
    let mut line = Zeroizing::new(String::with_capacity(password.len() + 1));
    line.push_str(password);
    line.push('\n');
    line
}

/// The password a write sends: made here, or read by `read_password` for the item named
/// `item`. Returns it, and whether it was generated.
fn password_from(
    source: PasswordSource,
    item: &str,
    read_password: &mut dyn FnMut(PasswordSource, &str) -> Result<SecretText, String>,
) -> Result<(SecretText, bool), Failure> {
    match source {
        PasswordSource::Generate(rules) => {
            let password = generate_password(&rules)?;
            Ok((SecretText::new(String::from(password.as_str())), true))
        }
        PasswordSource::Prompt | PasswordSource::Stdin => {
            let password = read_password(source, item).map_err(Failure::PasswordInput)?;
            Ok((password, false))
        }
    }
}

/// Reads one secret without echo: given the prompt, and what it is for error messages.
pub type ReadHiddenValue<'a> = &'a mut dyn FnMut(&str, &str) -> Result<SecretText, String>;

/// Reads a secret a write asks for: given the secret, the prompt to type it after, and what
/// it is for error messages. Typed without echo, or taken from `--secrets-stdin`.
pub type ReadAskedSecret<'a> =
    &'a mut dyn FnMut(&AskedSecret, &str, &str) -> Result<SecretText, String>;

/// The secrets of `asked` for the item `item`, read with `read_hidden` and handed to
/// `set`, each with the secret it answers.
fn read_asked(
    asked: &[AskedSecret],
    item: &str,
    read_hidden: ReadAskedSecret<'_>,
    set: &mut dyn FnMut(&AskedSecret, SecretText),
) -> Result<(), Failure> {
    for secret in asked {
        // The prompt is for the person at the terminal; `what` names the secret in an error
        // message, which stays English.
        let (prompt, what) = match secret {
            AskedSecret::Totp => {
                (tr!("TOTP secret for {item}: ", item = item), "TOTP secret".to_owned())
            }
            AskedSecret::HiddenField { name, .. } => (
                tr!("Value of hidden field {name} for {item}: ", name = name, item = item),
                format!("hidden field {name}"),
            ),
            AskedSecret::CardNumber => {
                (tr!("Card number for {item}: ", item = item), "card number".into())
            }
            AskedSecret::CardCode => {
                (tr!("Security code for {item}: ", item = item), "security code".to_owned())
            }
            AskedSecret::IdentityField(field) => (field.prompt(item), field.label().to_lowercase()),
            AskedSecret::Notes => (tr!("Notes for {item}: ", item = item), "notes".to_owned()),
        };
        // Without a terminal to type in, say how a script gives this secret instead.
        let typed = read_hidden(secret, &prompt, &what).map_err(|error| {
            Failure::PasswordInput(format!(
                "{error}; a script gives it with {}",
                secret.stdin_form()
            ))
        })?;
        set(secret, typed);
    }
    Ok(())
}

/// A `set` for [`read_asked`] that puts the secrets every kind of item shares, and a
/// login's TOTP secret, in `totp`, `notes` and `fields`.
fn set_login_secret<'a>(
    mut totp: Option<&'a mut Option<SecretText>>,
    notes: &'a mut Option<SecretText>,
    fields: &'a mut [VaultCustomField],
) -> impl FnMut(&AskedSecret, SecretText) + 'a {
    move |secret, value| match secret {
        AskedSecret::Totp => {
            if let Some(totp) = totp.as_deref_mut() {
                *totp = Some(value);
            }
        }
        AskedSecret::Notes => *notes = Some(value),
        AskedSecret::HiddenField { index, .. } => {
            if let Some(field) = fields.get_mut(*index) {
                field.value = value;
            }
        }
        // The parser asks for these with their own types only.
        AskedSecret::CardNumber | AskedSecret::CardCode | AskedSecret::IdentityField(_) => {}
    }
}

/// The request that saves `item`: the user's own, or an organization's in `place`.
fn create_request(item: VaultNewItem, place: Option<&ItemPlace>) -> Request {
    if let Some(ItemPlace { organization, collections }) = place {
        return Request::VaultCreateInCollections {
            organization: organization.clone(),
            collections: collections.clone(),
            item,
        };
    }
    match item {
        VaultNewItem::Login(login) => Request::VaultCreateLogin { login },
        VaultNewItem::Note(note) => Request::VaultCreateNote { note },
        VaultNewItem::Card(card) => Request::VaultCreateCard { card },
        VaultNewItem::Identity(identity) => Request::VaultCreateIdentity { identity },
    }
}

/// `item` as it is sent, with the secrets of `asked` typed in.
fn typed_new_item(
    item: &NewItem,
    asked: &[AskedSecret],
    read_hidden: ReadAskedSecret<'_>,
) -> Result<VaultNewItem, Failure> {
    let name = item.name().to_owned();
    Ok(match item.clone() {
        NewItem::Note(mut note) => {
            read_asked(
                asked,
                &name,
                read_hidden,
                &mut set_login_secret(None, &mut note.notes, &mut note.fields),
            )?;
            VaultNewItem::Note(note)
        }
        NewItem::Card(mut card) => {
            let mut set_fields = set_login_secret(None, &mut card.notes, &mut card.fields);
            read_asked(asked, &name, read_hidden, &mut |secret, value| match secret {
                AskedSecret::CardNumber => card.number = Some(value),
                AskedSecret::CardCode => card.code = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            VaultNewItem::Card(card)
        }
        NewItem::Identity(identity) => {
            let mut identity = *identity;
            let mut set_fields = set_login_secret(None, &mut identity.notes, &mut identity.fields);
            read_asked(asked, &name, read_hidden, &mut |secret, value| match secret {
                AskedSecret::IdentityField(field) => {
                    *field.slot(&mut identity.identity) = Some(value);
                }
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            VaultNewItem::Identity(identity)
        }
    })
}

/// The request that edits `item` with `changes`, with the secrets of `asked` typed in.
fn edit_item_request(
    item: &str,
    changes: &ItemChanges,
    asked: &[AskedSecret],
    read_hidden: ReadAskedSecret<'_>,
) -> Result<Request, Failure> {
    let item_name = item.to_owned();
    Ok(match changes.clone() {
        ItemChanges::Note(mut changes) => {
            let mut set = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            Request::VaultEditNote { item: item_name, changes }
        }
        ItemChanges::Card(mut changes) => {
            let mut set_fields = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut |secret, value| match secret {
                AskedSecret::CardNumber => changes.number = Some(value),
                AskedSecret::CardCode => changes.code = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            Request::VaultEditCard { item: item_name, changes }
        }
        ItemChanges::Identity(changes) => {
            let mut changes = *changes;
            let mut set_fields = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut |secret, value| match secret {
                AskedSecret::IdentityField(field) => {
                    *field.slot(&mut changes.identity) = Some(value);
                }
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            Request::VaultEditIdentity { item: item_name, changes }
        }
        // `--notes` alone is the one secret an SSH key edit types.
        ItemChanges::SshKey(mut changes) => {
            let mut no_fields = Vec::new();
            let mut set = set_login_secret(None, &mut changes.notes, &mut no_fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            Request::VaultEditSshKey { item: item_name, changes }
        }
    })
}

/// Refuses `operation` on a vault that is not unlocked, saying how to unlock it: a write
/// asks for nothing typed before the vault can take it.
pub(super) fn check_vault_unlocked<S: Read + Write>(
    client: &mut Client<S>,
    operation: &str,
) -> Result<(), Failure> {
    let vault = vault_status(client)?;
    let offers = VaultOffers::of(&vault);
    // Before the state: a vault that is only read says so, locked or not, and nothing is
    // typed for a write it will refuse.
    if let Some(refusal) = offers.write_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    let (received, command) = match vault.state {
        VaultState::Unlocked => return Ok(()),
        VaultState::Locked => ("locked", "chaveiro vault unlock"),
        VaultState::LoggedOut if offers.unavailable() => {
            return Err(Failure::VaultNotReady(offers.unavailable_words()));
        }
        VaultState::LoggedOut => ("logged out", "chaveiro vault login"),
    };
    Err(Failure::VaultNotReady(format!(
        "({operation}): expected an unlocked vault | received: {received}; `{}` first",
        render::in_vault(command, client.named_vault())
    )))
}

/// Carries out `chaveiro vault add`, `edit` or `rm`. Checks first that the vault is
/// unlocked, so that no secret is typed for nothing, then reads or makes the password
/// with `read_password`, reads the other secrets given without a value with
/// `read_hidden`, and sends the write. The answer and the rest work as in [`execute`](super::execute).
///
/// # Errors
/// [`Failure::VaultNotReady`] for a vault that is not unlocked;
/// [`Failure::PasswordInput`] when a secret could not be had; otherwise as [`execute`](super::execute).
pub fn write_to_vault<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    read_password: &mut dyn FnMut(PasswordSource, &str) -> Result<SecretText, String>,
    read_hidden: ReadAskedSecret<'_>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::Write {
        return Err(Failure::NotForTheDaemon);
    }
    check_vault_unlocked(client, row.command_name())?;
    let chosen = client.named_vault().map(str::to_owned);
    let chosen = chosen.as_deref();
    if let Command::VaultMove { item, to, into, keep, .. } = command {
        let target = MoveTarget { to, into: into.as_deref(), keep };
        return move_in_vault(client, item, &target, json, notice, terminal);
    }
    if let Command::VaultImport { file, format, columns, duplicates, dry_run } = command {
        let request = Request::VaultImport {
            file: absolute_file("vault import", file)?,
            format: *format,
            columns: columns.clone(),
            duplicates: *duplicates,
            dry_run: *dry_run,
            prompt: *dry_run,
        };
        return import_into_vault(client, request, json, notice, terminal);
    }
    // An agent older than one of the next four kinds of command answers unknown-request
    // before any dialog, so none of them asks what the agent lists.
    if let Command::VaultKeepassSettingsSet { changes, .. } = command {
        let request = Request::VaultKeepassSettingsSet { changes: changes.clone() };
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultKeepassSettingsChanged(answer) => {
                Some(printed(json, &answer, |answer| {
                    render::keepass_settings_changed(answer, chosen)
                }))
            }
            _ => None,
        });
    }
    if let Command::VaultTrashEmpty = command {
        let request = Request::VaultTrashEmpty;
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultTrashEmptied(answer) => {
                Some(printed(json, &answer, |answer| render::vault_trash_emptied(answer, chosen)))
            }
            _ => None,
        });
    }
    if let Some((request, change)) = history_request(command) {
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultHistoryWritten(answer) => Some(printed(json, &answer, |answer| {
                render::vault_history_written(change, answer, chosen)
            })),
            _ => None,
        });
    }
    if let Some((request, change)) = folder_request(command) {
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultFolderWritten(answer) => Some(printed(json, &answer, |answer| {
                render::vault_folder_written(change, answer, chosen)
            })),
            _ => None,
        });
    }
    let orders_fields = match command {
        Command::VaultEdit { changes, .. } => changes.field_order.is_some(),
        Command::VaultEditItem { changes, .. } => changes.field_order().is_some(),
        _ => false,
    };
    if orders_fields {
        check_orders_fields(client)?;
    }
    let names_folder = match command {
        Command::VaultAdd { login, .. } => login.folder.is_some(),
        Command::VaultEdit { changes, .. } => changes.folder.is_some(),
        Command::VaultAddItem { item, .. } => item.folder().is_some(),
        Command::VaultEditItem { changes, .. } => changes.folder().is_some(),
        _ => false,
    };
    if names_folder {
        check_takes_folders(client)?;
    }
    // Before anything is typed: an agent older than the request would refuse it after.
    if matches!(command, Command::VaultEditItem { changes: ItemChanges::SshKey(_), .. }) {
        check_knows_request(client, "--type ssh-key", "vault-edit-ssh-key", "the SSH key edit")?;
    }
    if matches!(
        command,
        Command::VaultAdd { place: Some(_), .. } | Command::VaultAddItem { place: Some(_), .. }
    ) {
        let request = "vault-create-in-collections";
        check_knows_request(client, "--collection", request, "the organization's new items")?;
    }
    let mut generated = false;
    let (request, written) = match command {
        Command::VaultAdd { login, password, asked, place, .. } => {
            let (password, made) = password_from(*password, &login.name, read_password)?;
            generated = made;
            let mut login = VaultLogin { password: Some(password), ..login.clone() };
            let name = login.name.clone();
            let mut set =
                set_login_secret(Some(&mut login.totp), &mut login.notes, &mut login.fields);
            read_asked(asked, &name, read_hidden, &mut set)?;
            drop(set);
            (
                create_request(VaultNewItem::Login(login), place.as_ref()),
                render::Written::Created(tr!("kind of item" => "login")),
            )
        }
        Command::VaultEdit { item, changes, password, asked, .. } => {
            let mut changes = changes.clone();
            if let Some(source) = password {
                let (password, made) = password_from(*source, item, read_password)?;
                generated = made;
                changes.password = Some(password);
            }
            let mut set =
                set_login_secret(Some(&mut changes.totp), &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            (Request::VaultEditLogin { item: item.clone(), changes }, render::Written::Edited)
        }
        Command::VaultAddItem { item, asked, place, .. } => {
            let kind = match item {
                NewItem::Note(_) => tr!("kind of item" => "secure note"),
                NewItem::Card(_) => tr!("kind of item" => "card"),
                NewItem::Identity(_) => tr!("kind of item" => "identity"),
            };
            let item = typed_new_item(item, asked, read_hidden)?;
            (create_request(item, place.as_ref()), render::Written::Created(kind))
        }
        Command::VaultEditItem { item, changes, asked, .. } => {
            (edit_item_request(item, changes, asked, read_hidden)?, render::Written::Edited)
        }
        Command::VaultRm { item, .. } => {
            (Request::VaultTrash { item: item.clone() }, render::Written::Trashed)
        }
        Command::VaultRestore { item, .. } => {
            (Request::VaultRestore { item: item.clone() }, render::Written::Restored)
        }
        // The answer says it deleted for good, as one of `vault rm` can.
        Command::VaultTrashDelete { item } => {
            (Request::VaultDelete { item: item.clone() }, render::Written::Trashed)
        }
        _ => return Err(Failure::NotForTheDaemon),
    };
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultWritten(answer) => Some(printed(json, &answer, |answer| {
            render::vault_written(written, answer, generated, chosen)
        })),
        _ => None,
    })
}

/// Sends the write `request`, saying first that a dialog is about to open when one can, and
/// returns the text `answered` makes of the answer; its `None` is an answer of another kind.
pub(super) fn ask_for_a_write<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: &Request,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
    answered: impl FnOnce(Response) -> Option<String>,
) -> Result<Zeroizing<String>, Failure> {
    if the_dialog_asks(client, terminal.is_some())? {
        notice(write_notice());
    }
    answered(send(client, request, terminal)?)
        .map(Zeroizing::new)
        .ok_or(Failure::UnexpectedAnswer { request: request.name() })
}

/// The request a history write command sends, and what its answer is about; `None` for any
/// other command.
fn history_request(command: &Command) -> Option<(Request, render::HistoryChange)> {
    Some(match command {
        Command::VaultHistoryRestore { item, number, .. } => (
            Request::VaultHistoryRestore { item: item.clone(), number: *number },
            render::HistoryChange::Restored,
        ),
        Command::VaultHistoryRemove { item, number, .. } => (
            Request::VaultHistoryRemove { item: item.clone(), number: *number },
            render::HistoryChange::Removed,
        ),
        _ => return None,
    })
}

/// The request a folder write command sends, and what its answer is about; `None` for any
/// other command.
fn folder_request(command: &Command) -> Option<(Request, render::FolderChange)> {
    Some(match command {
        Command::VaultFolderCreate { name, into, .. } => (
            Request::VaultFolderCreate { name: name.clone(), parent: into.clone() },
            render::FolderChange::Created,
        ),
        Command::VaultFolderRename { folder, name, .. } => (
            Request::VaultFolderRename { folder: folder.clone(), name: name.clone() },
            render::FolderChange::Renamed,
        ),
        Command::VaultFolderMove { folder, into, .. } => (
            Request::VaultFolderMove { folder: folder.clone(), parent: into.clone() },
            render::FolderChange::Moved,
        ),
        Command::VaultFolderRemove { folder, .. } => {
            (Request::VaultFolderRemove { folder: folder.clone() }, render::FolderChange::Removed)
        }
        Command::VaultFolderRestore { folder, .. } => {
            (Request::VaultFolderRestore { folder: folder.clone() }, render::FolderChange::Restored)
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
