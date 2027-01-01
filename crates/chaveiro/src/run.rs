// SPDX-License-Identifier: GPL-3.0-or-later

//! Carrying out a command against the daemon.

mod agent;
mod capabilities;
mod keepass;
mod ssh_keys;
#[cfg(test)]
mod test_support;
mod transfer;
mod vault_access;
mod vault_read;
mod vault_write;

use std::fmt;
use std::io::{Read, Write};

use chaveiro_core::display_text::lines_without_disguises;
use chaveiro_i18n::tr;
use chaveiro_proto::{
    CallError, Client, ControlError, DaemonGaveUp, DaemonStatus, ErrorCode, InputPending,
    NewVaultSource, Request, Response, TerminalAnswer, TerminalAsk, VaultFolder, VaultState,
    sso_login_command,
};
use serde::ser::Serialize;
use zeroize::Zeroizing;

use crate::cli::{Command, KeysFormat, QuickUnlockAction};
use crate::command_table::Route;
use crate::offers::VaultOffers;
use crate::render::{self, Style};
use crate::ssh_add;

use agent::wsl_refusals;
use keepass::{name_beside_the_vaults, no_vault_to_save_over};
use ssh_keys::{announce_a_locked_key, why_no_keys};
use vault_access::{announce_a_locked_vault, vault_status};
use vault_read::{
    code_lifetime_notice, in_folder, release_request, released_field_json, save_attachment,
    value_line,
};

pub use agent::{
    Logged, Reloaded, log, reload, reload_may_ask, reload_notice, reload_notice_wanted,
};
pub use capabilities::name_the_vault;
pub use keepass::{approve_new_vault_notice, change_key_notice, new_database_notice};
pub use ssh_keys::{
    add_key_notice, create_ssh_key, delete_device_key_notice, new_enclave_key_notice,
    new_key_notice, new_tpm_key_notice, read_key_file,
};
pub use transfer::export_notice;
pub use vault_access::{
    api_key_login_notice, enable_quick_unlock, login_notice, login_with_api_key,
    quick_unlock_notice, sso_login_notice, sso_terminal_login_notice, unlock_notice,
};
pub use vault_read::{
    FieldToCopy, ReleasedField, fetch_field_to_copy, fetch_fields_for_program,
    fetch_git_credential, is_plain_field, refuse_a_secret_on_a_terminal,
};
pub use vault_write::{
    ReadAskedSecret, ReadHiddenValue, generate_password, secret_line, write_notice, write_to_vault,
};

/// Why a command produced nothing to print.
#[derive(Debug)]
pub enum Failure {
    /// The call failed, or the daemon refused the request.
    Call(CallError),
    /// A login met key derivation settings the daemon refuses unless told otherwise.
    KdfChanged {
        /// What the agent answered.
        refusal: ControlError,
        /// The command that accepts the settings.
        command: String,
    },
    /// A password login of an account that has to use single sign-on.
    SsoRequired {
        /// What the agent answered, with the server's words.
        refusal: ControlError,
        /// The command that logs the account in.
        command: String,
    },
    /// The daemon does not know the request: it is older than this program.
    OlderAgent(ControlError),
    /// The daemon answered with a response of another kind than the request's.
    UnexpectedAnswer {
        /// The request that was sent.
        request: &'static str,
    },
    /// The command is not one [`execute`] carries out: a local one, `vault login
    /// --api-key`, which [`login_with_api_key`] does, a write, which [`write_to_vault`]
    /// does, or `vault get --copy`, which [`fetch_field_to_copy`] does.
    NotForTheDaemon,
    /// `vault get` of a secret field with standard output on a terminal, without `--show`
    /// or `--copy`; nothing was sent.
    SecretOnTerminal {
        /// The field asked for, as typed.
        field: String,
    },
    /// The API key could not be read; the message names the half and why.
    ApiKeyInput(String),
    /// The password of a login to write could not be read or made; nothing was sent.
    PasswordInput(String),
    /// A write needs an unlocked vault, and a database file needs to be readable; the
    /// message says how to get one.
    VaultNotReady(String),
    /// The vault's source cannot do what the command asks (log in to a file, write to a
    /// source that takes no writes); nothing was typed or sent.
    NotForThisVault(String),
    /// The key file to import could not be read or decrypted; nothing was sent.
    KeyInput(String),
    /// Quick unlock was not turned on before anything was sent: Windows Hello cannot run
    /// here, or the user said no at the terminal.
    QuickUnlockNotAsked(String),
    /// A file named on the command line has no absolute path, such as an empty one;
    /// nothing was sent.
    FileName(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Call(error) => error.to_string(),
            // The refusal is the agent's sentence, in English; what follows is this program's.
            Self::KdfChanged { refusal, command } => tr!(
                "{refusal}\nNothing was sent to the server. If your account uses these settings \
                 because you set them in the web vault, run `{command}`; if you did not, the \
                 server may not be the one you think it is.",
                refusal = refusal,
                command = command
            ),
            Self::SsoRequired { refusal, command } => tr!(
                "{refusal}\nThis account signs in with single sign-on. Run `{command}`.",
                refusal = refusal,
                command = command
            ),
            Self::OlderAgent(refusal) => tr!(
                "{refusal}\nThe agent is older than this chaveiro. Restart it to use this \
                 command: `chaveiro stop`, then start `chaveiro-agent` again.",
                refusal = refusal
            ),
            Self::UnexpectedAnswer { request } => format!(
                "(control response): expected the answer to \"{request}\" | received: an answer of another kind"
            ),
            Self::NotForTheDaemon => {
                "(command): expected one the agent carries out | received: a local one".to_owned()
            }
            Self::SecretOnTerminal { field } => format!(
                "(vault get): expected --show to print {field:?} on this terminal, or --copy to \
                 put it on the clipboard | received: neither, with standard output on a \
                 terminal; piped or redirected it prints without them"
            ),
            Self::ApiKeyInput(message)
            | Self::PasswordInput(message)
            | Self::VaultNotReady(message)
            | Self::NotForThisVault(message)
            | Self::KeyInput(message)
            | Self::QuickUnlockNotAsked(message)
            | Self::FileName(message) => message.clone(),
        };
        // The agent's words may name an item or repeat a server's answer.
        f.write_str(&lines_without_disguises(&text))
    }
}

impl From<CallError> for Failure {
    fn from(error: CallError) -> Self {
        Self::Call(error)
    }
}

fn pretty_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).map_or_else(|_| String::new(), |json| json + "\n")
}

/// What a command prints of `value`: its JSON under `--json`, else what `text` renders.
fn printed<T: Serialize>(json: bool, value: &T, text: impl FnOnce(&T) -> String) -> String {
    if json { pretty_json(value) } else { text(value) }
}

/// Answers the agent's questions in the terminal: see [`Client::call_answering`].
pub struct TerminalAnswerer<'a, S> {
    /// Whether a read of the connection would return at once, which while a question is
    /// open means the agent stopped waiting for its answer.
    pub input_pending: InputPending<'a, S>,
    /// Asks the user, giving up once the check it is handed turns true.
    pub answer: &'a mut dyn FnMut(&TerminalAsk, DaemonGaveUp<'_>) -> TerminalAnswer,
}

/// `file` as typed, made absolute against the current directory: the agent runs in
/// another one, and takes absolute paths only. Not resolved further, so a link stays a
/// link and a file that does not exist yet can be named.
///
/// # Errors
/// [`Failure::FileName`] for a name with no absolute form, such as an empty one.
fn absolute_file(option: &str, file: &str) -> Result<String, Failure> {
    let absolute = std::path::absolute(file).map_err(|error| {
        Failure::FileName(format!("({option}): expected a file name | received: {file:?}, {error}"))
    })?;
    absolute.into_os_string().into_string().map_err(|name| {
        Failure::FileName(format!("({option}): expected a path in UTF-8 | received: {name:?}"))
    })
}

/// Whether a question of the agent goes to its dialog. Always, without a terminal to
/// offer: the dialog is then the only way, and the request says so if it cannot open.
/// With one, only when the agent says a dialog can open; otherwise the terminal shows
/// its own prompt.
fn the_dialog_asks<S: Read + Write>(
    client: &mut Client<S>,
    offers_terminal: bool,
) -> Result<bool, Failure> {
    if !offers_terminal {
        return Ok(true);
    }
    Ok(daemon_status(client)?.prompter_available)
}

/// The daemon's status.
fn daemon_status<S: Read + Write>(client: &mut Client<S>) -> Result<Box<DaemonStatus>, Failure> {
    match client.call(&Request::Status)? {
        Response::Status(status) => Ok(status),
        _ => Err(Failure::UnexpectedAnswer { request: "status" }),
    }
}

/// Sends `request`, answering the agent's questions in `terminal` when there is one, and
/// reads the refusals a client has to explain differently.
fn send<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: &Request,
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Response, Failure> {
    let response = match terminal {
        Some(terminal) => client.call_answering(request, terminal.input_pending, terminal.answer),
        None => client.call(request),
    };
    response.map_err(|error| match error {
        CallError::Refused(refusal) if refusal.code == ErrorCode::KdfChanged => {
            let command = "chaveiro vault login --accept-kdf-change";
            Failure::KdfChanged {
                refusal,
                command: render::in_vault(command, client.named_vault()),
            }
        }
        CallError::Refused(refusal) if refusal.code == ErrorCode::UnknownRequest => {
            Failure::OlderAgent(refusal)
        }
        CallError::Refused(refusal) => match sso_login_command(refusal.reason.as_deref()) {
            Some(command) => Failure::SsoRequired {
                refusal,
                command: render::in_vault(&command, client.named_vault()),
            },
            None => Failure::Call(CallError::Refused(refusal)),
        },
        other => Failure::Call(other),
    })
}

/// Sends what `command` needs to the daemon and returns the text to print, in a buffer
/// that is wiped: for `vault get` it is a secret. `notice` is given what the user should
/// read on the side: that a dialog is about to open, how long a code lasts. `terminal`,
/// when there is one, answers what the agent asks in it.
///
/// # Errors
///
/// See [`Failure`]. Commands that need no daemon (`help`, `ssh setup`, `autostart`) are
/// [`Failure::NotForTheDaemon`]; the caller handles them before connecting.
pub fn execute<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    style: Style,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::Request {
        return Err(Failure::NotForTheDaemon);
    }
    let offers_terminal = terminal.is_some() && row.may_ask_for_a_secret;
    let request = match command {
        Command::Status => Request::Status,
        Command::SshKeys { .. } => Request::SshKeys,
        Command::SshLock { key } => Request::SshLock { key: key.clone() },
        Command::SshUnlock { key, keep_for } => {
            announce_a_locked_key(client, key, notice, offers_terminal)?;
            Request::SshUnlock { key: key.clone(), keep_for: keep_for.clone() }
        }
        // Approved in the agent's dialog only, where the PIN is typed: no terminal is offered.
        Command::SshTpmNew { name, pin, .. } => {
            notice(new_tpm_key_notice(*pin));
            Request::SshTpmCreate { name: name.clone(), pin: *pin }
        }
        Command::SshEnclaveNew { name, access, .. } => {
            notice(new_enclave_key_notice());
            Request::SshEnclaveCreate { name: name.clone(), access: *access }
        }
        Command::SshAdd(add) => {
            if add.gate.is_some() || add.retain.is_some() || !add.origins.is_empty() {
                notice(add_key_notice());
            }
            Request::SshAdd {
                name: add.name.clone().unwrap_or_default(),
                path: add.file.clone(),
                gate: add.gate.clone(),
                retain: add.retain.clone(),
                origins: add.origins.clone(),
                allow_unencrypted: add.allow_unencrypted,
            }
        }
        Command::BrowserList => Request::BrowserProfiles,
        Command::BrowserRevoke { profile } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::BrowserRevoke { profile: profile.clone() }
        }
        Command::SshTpmRemove { name, .. } => {
            notice(delete_device_key_notice());
            Request::SshTpmDelete { name: name.clone() }
        }
        Command::VaultStatus => Request::VaultStatus,
        Command::VaultUnlock => {
            // Ask first: an unlocked vault opens no dialog, and a locked one opens it
            // somewhere the user may not be looking.
            match client.call(&Request::VaultStatus)? {
                Response::Vault(vault) if vault.state == VaultState::Unlocked => {
                    return Ok(Zeroizing::new(render::vault_unlocked(&vault, false)));
                }
                Response::Vault(vault) if vault.state == VaultState::Locked => {
                    if the_dialog_asks(client, offers_terminal)? {
                        notice(unlock_notice());
                    }
                }
                // A file that cannot be read has nobody to log in to, and the daemon's
                // "logged out" would point at a login that does not exist.
                Response::Vault(vault) if VaultOffers::of(&vault).unavailable() => {
                    return Err(Failure::VaultNotReady(
                        VaultOffers::of(&vault).unavailable_words(),
                    ));
                }
                // A logged-out vault: the unlock itself says what is missing.
                Response::Vault(_) => {}
                _ => return Err(Failure::UnexpectedAnswer { request: "vault-status" }),
            }
            Request::VaultUnlock
        }
        Command::VaultLock => Request::VaultLock,
        Command::VaultLogin { email, accept_kdf_change } => {
            let vault = vault_status(client)?;
            if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
                return Err(Failure::NotForThisVault(refusal));
            }
            let session_is_good = vault.state != VaultState::LoggedOut && !vault.login_required;
            let same_account = match (email, &vault.account) {
                (Some(asked), Some(held)) => held.eq_ignore_ascii_case(asked.trim()),
                _ => true,
            };
            if session_is_good && same_account {
                return Ok(Zeroizing::new(render::vault_logged_in(
                    &vault,
                    false,
                    client.named_vault(),
                )));
            }
            // Another account than the one on the device opens no dialog: the agent
            // answers that a logout comes first.
            if !session_is_good && the_dialog_asks(client, offers_terminal)? {
                notice(login_notice());
            }
            Request::VaultLogin { email: email.clone(), accept_kdf_change: *accept_kdf_change }
        }
        Command::VaultLoginSso { organization, accept_kdf_change } => {
            let vault = vault_status(client)?;
            if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
                return Err(Failure::NotForThisVault(refusal));
            }
            if vault.state != VaultState::LoggedOut && !vault.login_required {
                return Ok(Zeroizing::new(render::vault_logged_in(
                    &vault,
                    false,
                    client.named_vault(),
                )));
            }
            // The browser opens whoever asks for the master password afterwards.
            notice(if the_dialog_asks(client, offers_terminal)? {
                sso_login_notice()
            } else {
                sso_terminal_login_notice()
            });
            Request::VaultLoginSso {
                organization: organization.clone(),
                accept_kdf_change: *accept_kdf_change,
            }
        }
        Command::VaultLogout => Request::VaultLogout,
        Command::VaultSync => Request::VaultSync,
        Command::VaultApproveSource => Request::VaultApproveSource,
        Command::VaultQuickUnlock(QuickUnlockAction::Status) => Request::VaultQuickUnlockStatus,
        Command::VaultQuickUnlock(QuickUnlockAction::Disable) => Request::VaultQuickUnlockDisable,
        Command::VaultList { search, trash, in_notes, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            if let (true, Some(search)) = (*in_notes, search) {
                Request::VaultSearch { search: search.clone(), prompt: true }
            } else if *trash {
                Request::VaultTrashed { search: search.clone(), prompt: true }
            } else {
                Request::VaultItems { search: search.clone(), prompt: true }
            }
        }
        Command::VaultGet { item, field, previous, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            release_request(item, field, *previous)
        }
        Command::VaultAttachmentGet { item, attachment, output, force } => {
            // Before the agent asks for anything that would not be saved.
            crate::attachment::check_output(output, *force).map_err(Failure::FileName)?;
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultAttachmentGet {
                item: item.clone(),
                attachment: attachment.clone(),
                prompt: true,
            }
        }
        // The agent lists every folder; `--trash` picks among them here.
        Command::VaultFolderList { .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultFolders { prompt: true }
        }
        Command::VaultHistory { item, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultHistory { item: item.clone(), prompt: true }
        }
        Command::VaultKeepassSettings => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultKeepassSettings { prompt: true }
        }
        Command::VaultExport { file, format, unencrypted } => {
            let file = absolute_file("vault export", file)?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(export_notice(*unencrypted));
            }
            Request::VaultExport { file, format: *format, unencrypted: *unencrypted }
        }
        Command::VaultKeepassCreate { path, key_file, save } => {
            // Before a database is made that could not be added.
            if *save {
                no_vault_to_save_over(client)?;
            }
            let path = absolute_file("vault keepass create", path)?;
            let key_file =
                key_file.as_deref().map(|file| absolute_file("--key-file", file)).transpose()?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(new_database_notice());
            }
            Request::VaultKeepassCreate { path, key_file }
        }
        Command::VaultKeepassChangeKey { key_file, remove_key_file, keep_password, .. } => {
            let key_file =
                key_file.as_deref().map(|file| absolute_file("--key-file", file)).transpose()?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(change_key_notice(*keep_password));
            }
            Request::VaultKeepassChangeKey {
                key_file,
                remove_key_file: *remove_key_file,
                keep_password: *keep_password,
            }
        }
        Command::Reload => {
            return reload(client, style).map(|reloaded| Zeroizing::new(reloaded.report));
        }
        Command::Stop => Request::Stop,
        Command::Gui => Request::OpenWindow,
        // Refused above: their rows have another route.
        _ => return Err(Failure::NotForTheDaemon),
    };
    let terminal = terminal.filter(|_| offers_terminal);
    let response = send(client, &request, terminal)?;
    let text = match (command, response) {
        (Command::Status, Response::Status(status)) => {
            let mut text = printed(json, &status, |status| render::status(style, status));
            // Only an agent with a WSL endpoint can have refused one, and a script reading
            // `--json` gets the status alone.
            if !json && status.wsl_endpoint.is_some() {
                text.push_str(&render::wsl_refusals_section(&wsl_refusals(client)));
            }
            text
        }
        (Command::SshKeys { format }, Response::SshKeys { keys }) => match format {
            // Nothing served may be an empty configuration or keys that failed to load:
            // only the status knows which.
            KeysFormat::Table if keys.is_empty() => render::no_keys_served(&why_no_keys(client)?),
            KeysFormat::Table => render::keys_table(style, &keys),
            KeysFormat::Json => pretty_json(&keys),
            KeysFormat::Public => render::public_keys(&keys),
        },
        (Command::SshLock { key }, Response::SshLocked { locked }) => {
            render::locked(key.as_deref(), locked)
        }
        (Command::SshUnlock { .. }, Response::SshUnlocked { key, already, remaining_seconds }) => {
            render::ssh_unlocked(&key, already, remaining_seconds)
        }
        (Command::SshTpmNew { .. }, Response::SshTpmCreated { key, pin }) => {
            printed(json, &serde_json::json!({ "key": key, "pin": pin }), |_| {
                render::tpm_key_created(&key, pin)
            })
        }
        (Command::SshEnclaveNew { .. }, Response::SshEnclaveCreated { key, access }) => {
            printed(json, &serde_json::json!({ "key": key, "access": access }), |_| {
                render::enclave_key_created(&key, access)
            })
        }
        (Command::SshAdd(add), Response::SshKeyAdded { key, config_file }) => {
            let entry = ssh_add::entry_text(add).map_err(Failure::KeyInput)?;
            printed(json, &serde_json::json!({ "key": key, "config_file": config_file }), |_| {
                render::file_key_added(&config_file, &entry, &key)
            })
        }
        (Command::BrowserList, Response::BrowserProfiles { profiles, verified }) => printed(
            json,
            &serde_json::json!({ "profiles": profiles, "verified": verified }),
            |_| {
                render::browser_profiles(
                    style,
                    &profiles,
                    verified,
                    &chaveiro_platform::local_time::SystemUtcOffsets,
                )
            },
        ),
        (Command::BrowserRevoke { .. }, Response::BrowserRevoked(profile)) => {
            printed(json, &profile, render::browser_revoked)
        }
        (Command::SshTpmRemove { .. }, Response::SshEntryRemoved { name, path }) => {
            printed(json, &serde_json::json!({ "name": name, "path": path }), |_| {
                render::file_key_removed(&name, &path)
            })
        }
        (Command::SshTpmRemove { .. }, Response::SshEnclaveDeleted { name, fingerprint }) => {
            printed(json, &serde_json::json!({ "name": name, "fingerprint": fingerprint }), |_| {
                render::enclave_key_deleted(&name, &fingerprint)
            })
        }
        (
            Command::SshTpmRemove { .. },
            Response::SshTpmDeleted { name, fingerprint, kept_key_name },
        ) => printed(
            json,
            &serde_json::json!({
                "name": name,
                "fingerprint": fingerprint,
                "kept_key_name": kept_key_name,
            }),
            |_| match &kept_key_name {
                None => render::tpm_key_deleted(&name, &fingerprint),
                Some(kept) => render::tpm_key_entry_removed(&name, &fingerprint, kept),
            },
        ),
        (Command::VaultStatus, Response::Vault(vault)) => {
            printed(json, &vault, |vault| render::vault_status(style, vault))
        }
        (Command::VaultUnlock, Response::Vault(vault)) => render::vault_unlocked(&vault, true),
        (Command::VaultLock, Response::Vault(vault)) => render::vault_locked(&vault),
        (Command::VaultLogin { .. } | Command::VaultLoginSso { .. }, Response::Vault(vault)) => {
            render::vault_logged_in(&vault, true, client.named_vault())
        }
        (Command::VaultLogout, Response::Vault(_)) => render::vault_logged_out(),
        (Command::VaultSync, Response::Vault(vault)) => render::vault_synced(&vault),
        (Command::VaultApproveSource, Response::VaultSourceApproved(approved)) => {
            render::vault_sources_approved(&approved)
        }
        (
            Command::VaultQuickUnlock(QuickUnlockAction::Status),
            Response::VaultQuickUnlock(held),
        ) => printed(json, &held, |held| render::quick_unlock_status(style, held)),
        (Command::VaultQuickUnlock(QuickUnlockAction::Disable), Response::VaultQuickUnlock(_)) => {
            render::quick_unlock_disabled()
        }
        (Command::VaultList { search, trash, folder, .. }, Response::VaultItems { items }) => {
            printed(json, &in_folder(items, folder.as_deref()), |shown| {
                if *trash {
                    render::trashed_items(style, shown, search.as_deref())
                } else {
                    render::vault_items(style, shown, search.as_deref())
                }
            })
        }
        (Command::VaultFolderList { trash }, Response::VaultFolders { folders }) => {
            let shown: Vec<VaultFolder> =
                folders.into_iter().filter(|folder| folder.trashed == *trash).collect();
            printed(json, &shown, |shown| render::vault_folders(style, shown, *trash))
        }
        (Command::VaultHistory { .. }, Response::VaultHistory(history)) => {
            printed(json, &history, |history| {
                render::vault_history(
                    style,
                    history,
                    &chaveiro_platform::local_time::SystemUtcOffsets,
                )
            })
        }
        (Command::VaultKeepassSettings, Response::VaultKeepassSettings(settings)) => {
            printed(json, &settings, render::keepass_settings)
        }
        (Command::VaultAttachmentGet { output, force, .. }, Response::VaultField(field)) => {
            save_attachment(output, *force, &field)?
        }
        (Command::VaultGet { .. }, Response::VaultField(field)) if json => {
            return Ok(released_field_json(&ReleasedField::pin(field)));
        }
        (Command::VaultGet { .. }, Response::VaultField(field)) => {
            let field = ReleasedField::pin(field);
            // Standard output carries the value alone, so that it can be piped.
            if let Some(seconds) = field.seconds_remaining {
                notice(&code_lifetime_notice(seconds));
            }
            return Ok(value_line(&field));
        }
        (Command::Stop, Response::Stopping) => {
            tr!("The agent locked its keys and is stopping.\n").to_owned()
        }
        (Command::Gui, Response::WindowOpened { already }) => render::window_opened(already),
        (Command::VaultExport { unencrypted, .. }, Response::VaultExport(report)) => {
            printed(json, &report, |report| render::vault_exported(report, *unencrypted))
        }
        (Command::VaultKeepassCreate { save: false, .. }, Response::KeepassCreated(created)) => {
            let beside = name_beside_the_vaults(client);
            printed(json, &created, |created| match &beside {
                Some(name) => render::keepass_created_beside(created, name),
                None => render::keepass_created(created),
            })
        }
        (Command::VaultKeepassCreate { save: true, .. }, Response::KeepassCreated(created)) => {
            let source = NewVaultSource::Keepass {
                path: created.path.clone(),
                key_file: created.key_file.clone(),
            };
            notice(approve_new_vault_notice());
            match client.call(&Request::VaultSetup { source }) {
                Ok(Response::VaultSetUp { config_file }) => printed(json, &created, |created| {
                    render::keepass_created_and_saved(created, &config_file)
                }),
                // The database is made all the same: say so, with the lines to add by hand.
                Ok(_) => {
                    notice(&render::keepass_created(&created));
                    return Err(Failure::UnexpectedAnswer { request: "vault-setup" });
                }
                Err(error) => {
                    notice(&render::keepass_created(&created));
                    return Err(error.into());
                }
            }
        }
        (Command::VaultKeepassChangeKey { .. }, Response::KeepassKeyChanged(changed)) => {
            printed(json, &changed, |changed| {
                render::keepass_key_changed(changed, client.named_vault())
            })
        }
        _ => return Err(Failure::UnexpectedAnswer { request: request.name() }),
    };
    Ok(Zeroizing::new(text))
}

#[cfg(test)]
mod tests;
