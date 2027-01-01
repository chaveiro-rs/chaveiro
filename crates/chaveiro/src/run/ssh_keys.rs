// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH keys: serving, unlocking, making, importing and removing them.

use std::io::{Read, Write};
use std::path::Path;

use chaveiro_i18n::tr;
use chaveiro_proto::{
    Client, Request, Response, SecretText, SshKeyMaterial, SshKeyState, VaultNewSshKey,
};
use chaveiro_ssh::key::{KeyError, UnlockError};
use chaveiro_ssh::new_key::{KeyFile, NewKey};
use zeroize::Zeroizing;

use super::capabilities::check_new_key_takes_folders;
use super::vault_write::check_vault_unlocked;
use super::{
    Failure, ReadHiddenValue, TerminalAnswerer, daemon_status, printed, send, the_dialog_asks,
};
use crate::cli::Command;
use crate::command_table::Route;
use crate::render;

/// What `chaveiro ssh new --source tpm` says while the agent's dialog is open: the PIN is
/// typed there, never on the command line.
#[must_use]
pub fn new_tpm_key_notice(pin: bool) -> &'static str {
    if pin {
        tr!("Type the new key's PIN twice in the chaveiro dialog.")
    } else {
        tr!("Confirm the new TPM key in the chaveiro dialog.")
    }
}

/// What `chaveiro ssh new --source secure-enclave` says while the agent's dialog is open.
#[must_use]
pub fn new_enclave_key_notice() -> &'static str {
    tr!("Confirm the new Secure Enclave key in the chaveiro dialog.")
}

/// What `chaveiro ssh rm` says before the request. Only the daemon knows whether the key is
/// in a device, which it deletes after asking, or a file whose entry it removes.
#[must_use]
pub fn delete_device_key_notice() -> &'static str {
    tr!("A key in the TPM or Secure Enclave is deleted after you confirm in the chaveiro dialog.")
}

/// What `chaveiro ssh add` says when the entry sets something the dialog may ask about.
#[must_use]
pub fn add_key_notice() -> &'static str {
    tr!("If the chaveiro dialog opens, approve the settings the new entry loosens.")
}

/// Asks the daemon why it serves no key.
pub(super) fn why_no_keys<S: Read + Write>(
    client: &mut Client<S>,
) -> Result<render::NoKeys, Failure> {
    let status = daemon_status(client)?;
    Ok(render::NoKeys::of(&status))
}

/// Asks the daemon whether key `key` is locked, and when it is tells the user that the
/// request about to be sent opens the dialog for its passphrase. An unknown key is left
/// to the request to report.
pub(super) fn announce_a_locked_key<S: Read + Write>(
    client: &mut Client<S>,
    key: &str,
    notice: &mut dyn FnMut(&str),
    offers_terminal: bool,
) -> Result<(), Failure> {
    let Response::SshKeys { keys } = client.call(&Request::SshKeys)? else {
        return Err(Failure::UnexpectedAnswer { request: "ssh-keys" });
    };
    let locked =
        keys.iter().any(|served| served.name == key && served.state == SshKeyState::Locked);
    if locked && the_dialog_asks(client, offers_terminal)? {
        notice(&tr!("Type the passphrase of {key} in the chaveiro dialog.", key = key));
    }
    Ok(())
}

/// What `chaveiro ssh new` and `ssh import` say while the agent's dialog is open.
#[must_use]
pub fn new_key_notice() -> &'static str {
    tr!("Approve the new key in the chaveiro dialog.")
}

/// Reads the private key file `file` for `ssh import`, asking `read_hidden` for its
/// passphrase when it is encrypted, and decrypts it here: the agent gets the key
/// unencrypted, as the vault stores it.
///
/// # Errors
/// [`Failure::KeyInput`] for a file that cannot be read or decrypted; the message names
/// the file, never its content or the passphrase.
pub fn read_key_file(file: &str, read_hidden: ReadHiddenValue<'_>) -> Result<NewKey, Failure> {
    let key_file = KeyFile::read(Path::new(file))
        .map_err(|error| Failure::KeyInput(unreadable_import_words(file, &error)))?;
    let passphrase = if key_file.is_encrypted() {
        let typed = read_hidden(&tr!("Passphrase for {file}: ", file = file), "passphrase")
            .map_err(Failure::KeyInput)?;
        Some(typed)
    } else {
        None
    };
    key_file.into_new_key(passphrase.as_ref().map(SecretText::expose)).map_err(|error| {
        Failure::KeyInput(match error {
            UnlockError::WrongSecret => format!(
                "(ssh import {file}): expected the passphrase of the key | received: one that \
                 does not decrypt it; nothing was sent"
            ),
            other => format!("(ssh import {file}): {other}"),
        })
    })
}

/// Why `ssh import` cannot read `file`. A FIDO security key file is told where it goes
/// instead: the vault stores private keys, and this one has none to store, so the agent
/// serves the file itself from a configuration entry.
fn unreadable_import_words(file: &str, error: &KeyError) -> String {
    let words = format!("(ssh import {file}) {error}");
    if matches!(error, KeyError::SecurityKey) {
        format!(
            "{words}; the vault cannot hold it. To serve the file, add a [keys.<name>] entry \
             with source = \"security-key\" and path = \"{file}\" to the configuration"
        )
    } else {
        words
    }
}

/// The name `ssh import` gives a key when none is given: its comment, else the file's
/// name without its directory and extension.
fn imported_key_name(file: &str, key: &NewKey) -> String {
    let comment = key.comment().trim();
    if !comment.is_empty() {
        return comment.to_owned();
    }
    let path = Path::new(file);
    path.file_stem().map_or_else(|| file.to_owned(), |stem| stem.to_string_lossy().into_owned())
}

/// Carries out `chaveiro ssh new` or `ssh import`. Checks first that the vault is
/// unlocked, so that no passphrase is typed for nothing; for an import, reads and decrypts
/// the key file with [`read_key_file`] and sends the key unencrypted, then sends the new
/// key. The agent makes a generated key only once the user approves.
///
/// # Errors
/// [`Failure::VaultNotReady`] for a vault that is not unlocked; [`Failure::KeyInput`]
/// for a key file that cannot be read; otherwise as [`execute`](super::execute).
pub fn create_ssh_key<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    read_hidden: ReadHiddenValue<'_>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::NewSshKey {
        return Err(Failure::NotForTheDaemon);
    }
    check_vault_unlocked(client, row.words)?;
    let folder = match command {
        Command::SshNew { key, .. } => key.folder.as_deref(),
        Command::SshImport { folder, .. } => folder.as_deref(),
        _ => None,
    };
    // Before the key file's passphrase is typed: an older agent would save the key in no
    // folder.
    if folder.is_some_and(|folder| !folder.is_empty()) {
        check_new_key_takes_folders(client)?;
    }
    let key = match command {
        Command::SshNew { key, .. } => key.clone(),
        Command::SshImport { file, name, notes, favorite, policy, folder, .. } => {
            let read = read_key_file(file, read_hidden)?;
            VaultNewSshKey {
                name: name.clone().unwrap_or_else(|| imported_key_name(file, &read)),
                // A copy the request wipes; `read` wipes its own when dropped.
                material: SshKeyMaterial::Import {
                    private_key: SecretText::new(read.private_key().to_owned()),
                },
                notes: notes.clone(),
                favorite: *favorite,
                policy: policy.clone(),
                folder: folder.clone(),
            }
        }
        _ => return Err(Failure::NotForTheDaemon),
    };
    if the_dialog_asks(client, terminal.is_some())? {
        notice(new_key_notice());
    }
    let request = Request::VaultCreateSshKey { key };
    match send(client, &request, terminal)? {
        Response::VaultSshKeyCreated(answer) => {
            Ok(Zeroizing::new(printed(json, &answer, |answer| {
                render::ssh_key_created(answer, client.named_vault())
            })))
        }
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

#[cfg(test)]
mod tests;
