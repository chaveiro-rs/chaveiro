// SPDX-License-Identifier: GPL-3.0-or-later

//! The control channel: what the CLI and the GUI ask of the daemon.
//!
//! The endpoint can be opened by the user's own processes only, like the agent's. No
//! request carries the master password in: an unlock is typed into the daemon's own dialog, or, with
//! no dialog, into the client's terminal when the request offers it, as an answer to the
//! daemon's question (see [`crate::terminal`]). Two requests hand a secret out:
//! `vault-get`, only as `[vault].cli_gate` allows, and `vault-generate-password`, a new
//! random one. The vault writes carry the secrets of the item they write, and are asked
//! about in the dialog first.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_core::config_edit::NewFileEntry;
use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, Request, RequestScope, Response, WipingBufReader, read_request,
    write_response,
};
use chaveiro_ssh::agent::{Approver, Question, Requester};

use crate::acceptor::accept_each;
use crate::daemon::{DaemonState, StopReason};
use crate::events::forward_events;
use crate::policy_edit::{self, EditLimits};
use crate::requester::requester_of;
use crate::terminal::{Connection, ConnectionTerminal};
use crate::vault::items::browser::{self, BrowserSession};
use crate::vault::keepass_commands::{self, KeyChangeRequest};
use crate::vault::transfer::export::{self, ExportRequest};
use crate::vault::transfer::import::{self, ImportRequest};
use crate::vault::write::{Changes, NewItem};
use crate::vault::{
    approve_source, collections, commands, empty_trash, folders, history, items, keepass_settings,
    login, move_item, write as vault_write,
};
use crate::{
    diagnostics, enclave_keys, file_keys, reload_approval, settings_edit, tpm_keys, vault_setup,
};

mod lock;
mod status;

use lock::{lock, unlock};
#[cfg(test)]
pub(crate) use status::note_context_of;
use status::status;
pub(crate) use status::{problems, ssh_key, unknown_key, wire_policy};

/// Control connections served at once: a GUI, a few CLI calls, and room to spare.
const MAX_CONNECTIONS: usize = 16;

/// The most audit records one request returns. A client that wants more reads the file.
const MAX_AUDIT_RECORDS: u32 = 10_000;

/// Accepts control connections on `listener` until it fails for good.
pub(crate) fn serve_control(listener: &Listener, state: &Arc<DaemonState>) -> io::Error {
    let state = Arc::clone(state);
    accept_each(listener, "control-connection", MAX_CONNECTIONS, move |stream| {
        serve_connection(stream, &state);
    })
}

/// The client of one control connection.
#[derive(Clone, Copy)]
pub(crate) struct Caller<'a> {
    /// Its process, for the dialog and the audit log.
    pub(crate) requester: &'a Requester,
    /// True once it has gone away: nobody waits for the answer any more.
    pub(crate) hung_up: &'a dyn Fn() -> bool,
    /// Its terminal, when it offered one for typed secrets.
    pub(crate) terminal: Option<&'a dyn Approver>,
    /// It is the daemon's own window: the process the daemon started, by id and start
    /// time. See [`crate::window`].
    pub(crate) window: bool,
    /// What its connection asked a browser profile to sign; `None` for a caller without a
    /// connection, which no browser is.
    pub(crate) browser: Option<&'a BrowserSession>,
    /// The vault a vault request names; `None` for the default one.
    pub(crate) vault: Option<&'a str>,
    /// The name the audit records of the request give its vault: see
    /// [`crate::daemon::OpenVault::audit_name`]. Set by [`respond`].
    pub(crate) audit_vault: Option<&'a str>,
}

impl Caller<'_> {
    /// The process a refused question is not asked again of for a moment: see
    /// [`chaveiro_ssh::agent::Question::asker`]. Never the daemon's own window: each of
    /// its requests is a click of the user, who may well try again at once after a
    /// mistaken Deny.
    pub(crate) fn asker(&self) -> Option<ProcessIdentity> {
        if self.window {
            return None;
        }
        self.requester.lineage.as_ref().map(|lineage| lineage.process)
    }

    /// A question of this client's request, with no code, system check or burst offer.
    /// `vault` is the name the dialog shows: [`DaemonState::vault_name_for_dialog`].
    /// `unapproved_source` is for every caller to decide: a question that takes the secret
    /// of a vault warns when the user never approved where that vault is.
    pub(crate) fn question(
        &self,
        ask: prompt::Ask,
        subject: prompt::Subject,
        action: prompt::Action,
        vault: Option<String>,
        unapproved_source: Option<prompt::UnapprovedVaultSource>,
    ) -> Question {
        Question {
            ask,
            subject,
            action,
            origin: prompt::Origin::Local,
            process: self.requester.process.clone(),
            asker: self.asker(),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault,
            unapproved_source,
            burst_seconds: None,
        }
    }
}

/// Answers the requests of one client until it disconnects.
fn serve_connection(stream: Stream, state: &DaemonState) {
    // Identify the peer before anything else: the record is taken at connect time.
    let requester = stream.peer().map_or_else(|_| Requester::default(), |peer| requester_of(&peer));
    // Shared with the questions a request asks in the client's terminal.
    let connection: Connection = Mutex::new(WipingBufReader::new(stream));
    let locked = || connection.lock().unwrap_or_else(PoisonError::into_inner);
    let browser = BrowserSession::default();
    loop {
        let request = match read_request(&mut *locked()) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(error) => {
                diagnostics::warning(format_args!("control connection closed: {error}"));
                return;
            }
        };
        if let Ok(incoming) = &request
            && incoming.request == Request::Watch
        {
            let mut stream = locked();
            // Window events go to the process the daemon takes for its window now, not to
            // one it replaced since.
            let window_process = if state.window.is_window(&requester) {
                requester.lineage.as_ref().map(|lineage| lineage.process)
            } else {
                None
            };
            let window = window_process.is_some();
            match state.events.subscribe(window_process) {
                Ok(subscription) => {
                    // The connection is the subscription from here on: nothing more is read.
                    if write_response(stream.get_mut(), &Response::Watching { window }).is_ok() {
                        // Lets a write to a client that stopped reading be ended.
                        match stream.get_ref().interrupter() {
                            Ok(interrupter) => {
                                forward_events(&subscription, stream.get_mut(), &|| {
                                    interrupter.interrupt()
                                })
                            }
                            Err(error) => diagnostics::warning(format_args!(
                                "watch connection closed: no way to bound its writes: {error}"
                            )),
                        }
                    }
                    return;
                }
                Err(refusal) => {
                    if write_response(stream.get_mut(), &Response::Error(refusal)).is_err() {
                        return;
                    }
                    continue;
                }
            }
        }
        let client_confirms = request.as_ref().is_ok_and(|incoming| incoming.terminal_confirm);
        let terminal = ConnectionTerminal::new(&connection, client_confirms);
        let response = match &request {
            Ok(incoming) => {
                // Held only for moments by the terminal: a connection it holds is busy,
                // not gone.
                let hung_up = || {
                    connection.try_lock().is_ok_and(|stream| stream.get_ref().peer_has_hung_up())
                };
                let caller = Caller {
                    requester: &requester,
                    hung_up: &hung_up,
                    // Not witnessed: whoever drives the control socket answers it. A
                    // password typed for an unapproved source is checked by that source's
                    // own server only, so it approves nothing; `vault approve` checks it
                    // against the key that verified the baseline instead, which only the
                    // user's master password makes. The word a client types first
                    // (`TerminalAsk::confirm_word`) is friction on top of that, never a
                    // witness: the agent does not learn whether it was typed.
                    terminal: incoming.terminal.then_some(&terminal as &dyn Approver),
                    // Asked at each request: the window may have ended since the last.
                    window: state.window.is_window(&requester),
                    browser: Some(&browser),
                    vault: incoming.vault.as_deref(),
                    audit_vault: None,
                };
                respond(state, &incoming.request, &caller)
            }
            Err(error) => Response::Error(error.clone()),
        };
        // What the request left on the stack below this frame: a vault read leaves the
        // AES key schedules of the keys it opened.
        chaveiro_core::secret::scrub_stack();
        if write_response(locked().get_mut(), &response).is_err() || terminal.out_of_step() {
            return;
        }
        if matches!(response, Response::Stopping) {
            // Only after the answer is out, so the client hears it.
            state.request_stop(StopReason::Requested);
            return;
        }
    }
}

/// Carries out one request.
pub(crate) fn respond(state: &DaemonState, request: &Request, caller: &Caller<'_>) -> Response {
    // A vault request's records name the vault it is about. A request about no vault,
    // or about one that is not there, names none; the latter's error says which.
    let audit_vault = if request.scope() == RequestScope::Vault {
        state.vault_for(caller.vault).ok().filter(|vault| vault.named_table)
    } else {
        None
    };
    let caller = &Caller { audit_vault: audit_vault.map(|vault| vault.name.as_str()), ..*caller };
    let vault = |done| answer(done, Response::Vault);
    let quick_unlock = |done| answer(done, Response::VaultQuickUnlock);
    let written = |done| answer(done, Response::VaultWritten);
    let history_written = |done| answer(done, Response::VaultHistoryWritten);
    let folder_written = |done| answer(done, Response::VaultFolderWritten);
    match request {
        Request::Status => Response::Status(Box::new(status(state))),
        Request::SshKeys => {
            let limits = EditLimits::of(state);
            let keys = state.agent.statuses();
            Response::SshKeys {
                keys: keys.iter().map(|key| ssh_key(key, limits.for_key(key))).collect(),
            }
        }
        Request::SshLock { key } => lock(state, key.as_deref(), caller),
        Request::SshUnlock { key, keep_for } => unlock(state, key, keep_for.as_deref(), caller),
        Request::SshSetPolicy { key, policy } => {
            policy_edit::set_policy(state, caller, key, policy)
        }
        Request::SshTpmCreate { name, pin } => tpm_keys::create(state, caller, name, *pin),
        Request::SshTpmDelete { name } => tpm_keys::delete(state, caller, name),
        Request::SshAdd { name, path, gate, retain, origins, allow_unencrypted } => {
            let entry = NewFileEntry {
                path,
                allow_unencrypted: *allow_unencrypted,
                gate: gate.as_deref(),
                retain: retain.as_deref(),
                origins,
            };
            file_keys::add(state, caller, name, &entry)
        }
        Request::SshEnclaveCreate { name, access } => {
            enclave_keys::create(state, caller, name, *access)
        }
        Request::VaultStatus => vault(commands::status(state, caller)),
        Request::VaultUnlock => vault(commands::unlock(state, caller)),
        Request::VaultLock => vault(commands::lock(state, caller)),
        Request::VaultLogin { email, accept_kdf_change } => {
            vault(login::login(state, caller, email.as_deref(), *accept_kdf_change))
        }
        Request::VaultLoginApiKey { client_id, client_secret, accept_kdf_change } => {
            vault(login::login_with_api_key(
                state,
                caller,
                client_id.expose(),
                client_secret.expose(),
                *accept_kdf_change,
            ))
        }
        Request::VaultLoginSso { organization, accept_kdf_change } => {
            vault(login::login_with_sso(state, caller, organization.as_deref(), *accept_kdf_change))
        }
        Request::VaultLogout => vault(commands::logout(state, caller)),
        Request::VaultSync => vault(commands::sync(state, caller)),
        Request::VaultQuickUnlockStatus => {
            quick_unlock(commands::quick_unlock_status(state, caller))
        }
        Request::VaultQuickUnlockEnable => {
            quick_unlock(commands::enable_quick_unlock(state, caller))
        }
        Request::VaultQuickUnlockDisable => {
            quick_unlock(commands::disable_quick_unlock(state, caller))
        }
        Request::VaultItems { search, prompt } => {
            answer(items::list(state, caller, search.as_deref(), *prompt), |items| {
                Response::VaultItems { items }
            })
        }
        Request::VaultSearch { search, prompt } => {
            answer(items::search(state, caller, search, *prompt), |items| Response::VaultItems {
                items,
            })
        }
        Request::VaultGet { item, field, prompt } => {
            answer(items::get(state, caller, item, field, *prompt), Response::VaultField)
        }
        Request::VaultCredential { query } => {
            answer(items::credential(state, caller, query), Response::VaultCredential)
        }
        Request::BrowserChallenge => {
            answer(browser::challenge(caller), |challenge| Response::BrowserChallenge { challenge })
        }
        Request::BrowserPair { proof, profile } => {
            answer(browser::pair(state, caller, proof, profile), Response::BrowserPaired)
        }
        Request::BrowserLogins { proof, page } => {
            answer(browser::logins(state, caller, proof, page), |logins| Response::BrowserLogins {
                logins,
            })
        }
        Request::BrowserFill { proof, page, item } => {
            answer(browser::fill(state, caller, proof, page, item), Response::VaultCredential)
        }
        Request::BrowserProfiles => {
            answer(browser::profiles(state, caller), |(profiles, verified)| {
                Response::BrowserProfiles { profiles, verified }
            })
        }
        Request::BrowserRevoke { profile } => {
            answer(browser::revoke(state, caller, profile), Response::BrowserRevoked)
        }
        Request::VaultRun { program, fields } => {
            answer(items::run(state, caller, program, fields), |fields| Response::VaultRun {
                fields,
            })
        }
        Request::VaultCreateLogin { login } => written(vault_write::create(state, caller, login)),
        Request::VaultEditLogin { item, changes } => {
            written(vault_write::edit(state, caller, item, changes))
        }
        Request::VaultTrash { item } => written(vault_write::trash(state, caller, item)),
        Request::VaultCreateSshKey { key } => {
            answer(vault_write::create_ssh_key(state, caller, key), Response::VaultSshKeyCreated)
        }
        Request::VaultGeneratePassword { rules } => {
            answer(vault_write::generate(rules), |password| Response::GeneratedPassword {
                password,
            })
        }
        Request::VaultKeepassCreate { path, key_file } => answer(
            keepass_commands::create(state, caller, path, key_file.as_deref()),
            Response::KeepassCreated,
        ),
        Request::VaultSetup { source } => vault_setup::set_up(state, caller, source),
        Request::VaultKeepassChangeKey { key_file, remove_key_file, keep_password } => {
            let request = KeyChangeRequest {
                key_file: key_file.as_deref(),
                remove_key_file: *remove_key_file,
                keep_password: *keep_password,
            };
            answer(
                keepass_commands::change_key(state, caller, request),
                Response::KeepassKeyChanged,
            )
        }
        Request::VaultApproveSource => {
            answer(approve_source::approve(state, caller), Response::VaultSourceApproved)
        }
        Request::VaultExport { file, format, unencrypted } => {
            let request = ExportRequest { file, format: *format, unencrypted: *unencrypted };
            answer(export::export(state, caller, request), Response::VaultExport)
        }
        Request::VaultImport { file, format, columns, duplicates, dry_run, prompt } => {
            let request = ImportRequest {
                file,
                format: *format,
                columns,
                duplicates: *duplicates,
                dry_run: *dry_run,
                prompt: *prompt,
            };
            answer(import::import(state, caller, request), Response::VaultImport)
        }
        Request::VaultMove { item, to, into, picks } => answer(
            move_item::move_item(state, caller, item, to, into.as_deref(), picks),
            Response::VaultMoved,
        ),
        Request::VaultMergePreview { item, to, into } => answer(
            move_item::merge_preview(state, caller, item, to, into),
            Response::VaultMergePreview,
        ),
        Request::VaultCollections { prompt } => {
            answer(collections::list(state, caller, *prompt), |collections| {
                Response::VaultCollections { collections }
            })
        }
        Request::VaultCreateInCollections { organization, collections, item } => written(
            vault_write::create_in_collections(state, caller, item, organization, collections),
        ),
        Request::VaultFolders { prompt } => {
            answer(folders::list(state, caller, *prompt), |folders| Response::VaultFolders {
                folders,
            })
        }
        Request::VaultFolderCreate { name, parent } => {
            folder_written(folders::create(state, caller, name, parent.as_deref()))
        }
        Request::VaultFolderRename { folder, name } => {
            folder_written(folders::rename(state, caller, folder, name))
        }
        Request::VaultFolderMove { folder, parent } => {
            folder_written(folders::move_into(state, caller, folder, parent.as_deref()))
        }
        Request::VaultFolderRemove { folder } => {
            folder_written(folders::remove(state, caller, folder))
        }
        Request::VaultFolderRestore { folder } => {
            folder_written(folders::restore(state, caller, folder))
        }
        Request::VaultTrashEmpty => {
            answer(empty_trash::empty(state, caller), Response::VaultTrashEmptied)
        }
        Request::VaultHistory { item, prompt } => {
            answer(history::list(state, caller, item, *prompt), Response::VaultHistory)
        }
        Request::VaultHistoryPassword { item, number, prompt } => {
            answer(items::get_previous(state, caller, item, *number, *prompt), Response::VaultField)
        }
        Request::VaultAttachmentGet { item, attachment, prompt } => answer(
            items::get_attachment(state, caller, item, attachment, *prompt),
            Response::VaultField,
        ),
        Request::VaultHistoryRestore { item, number } => {
            history_written(history::restore(state, caller, item, *number))
        }
        Request::VaultHistoryRemove { item, number } => {
            history_written(history::remove(state, caller, item, *number))
        }
        Request::VaultKeepassSettings { prompt } => {
            answer(keepass_settings::show(state, caller, *prompt), Response::VaultKeepassSettings)
        }
        Request::VaultKeepassSettingsSet { changes } => answer(
            keepass_settings::set(state, caller, changes),
            Response::VaultKeepassSettingsChanged,
        ),
        Request::Reload => reload_approval::reload(state, caller),
        Request::Settings => settings_edit::settings(state),
        Request::SettingsSet { settings } => settings_edit::set_settings(state, caller, settings),
        Request::AuditTail { limit } => {
            let limit = usize::try_from((*limit).min(MAX_AUDIT_RECORDS)).unwrap_or(usize::MAX);
            let records = state.audit.recent(limit).map_err(|error| {
                ControlError::new(
                    ErrorCode::Failed,
                    format!("(audit log): expected a readable log | received: {error}"),
                )
            });
            answer(records, |records| Response::AuditTail { records })
        }
        Request::AuditVerify => {
            let breaks = state.audit.verify_chain().map_err(|error| {
                ControlError::new(
                    ErrorCode::Failed,
                    format!(
                        "(audit log): expected files that can be read to check the chain | received: {error}"
                    ),
                )
            });
            answer(breaks, |breaks| Response::AuditChain { breaks })
        }
        Request::Stop => Response::Stopping,
        // The connection serves it before it gets here: it takes the connection over.
        Request::Watch => Response::Error(ControlError::new(
            ErrorCode::Failed,
            "(watch): expected it on a control connection of its own | received: it as one \
             request among others",
        )),
        Request::OpenWindow => {
            answer(state.window.open(&state.events, state.window_config().tray), |already| {
                Response::WindowOpened { already }
            })
        }
        // A window with a program attached is no window here. `replace` checks only the
        // process's identity again, under its lock, so that a window replaced meanwhile
        // cannot have its successor replaced.
        Request::ReplaceWindow if !caller.window => {
            Response::Error(crate::window::replacement_refused())
        }
        Request::ReplaceWindow => {
            answer(state.window.replace(caller.requester, &state.events), |()| {
                Response::WindowReplaced
            })
        }
        Request::VaultCreateNote { note } => {
            written(vault_write::create_item(state, caller, NewItem::Note(note)))
        }
        Request::VaultCreateCard { card } => {
            written(vault_write::create_item(state, caller, NewItem::Card(card)))
        }
        Request::VaultCreateIdentity { identity } => {
            written(vault_write::create_item(state, caller, NewItem::Identity(identity)))
        }
        Request::VaultEditNote { item, changes } => {
            written(vault_write::edit_item(state, caller, item, Changes::Note(changes)))
        }
        Request::VaultEditCard { item, changes } => {
            written(vault_write::edit_item(state, caller, item, Changes::Card(changes)))
        }
        Request::VaultEditIdentity { item, changes } => {
            written(vault_write::edit_item(state, caller, item, Changes::Identity(changes)))
        }
        Request::VaultEditSshKey { item, changes } => {
            written(vault_write::edit_item(state, caller, item, Changes::SshKey(changes)))
        }
        Request::VaultRestore { item } => written(vault_write::restore(state, caller, item)),
        Request::VaultDelete { item } => written(vault_write::delete(state, caller, item)),
        Request::VaultTrashed { search, prompt } => {
            answer(items::list_trashed(state, caller, search.as_deref(), *prompt), |items| {
                Response::VaultItems { items }
            })
        }
    }
}

/// The response to a request: what `done` holds, in the form `into` gives it, or the
/// error.
fn answer<T>(done: Result<T, ControlError>, into: impl FnOnce(T) -> Response) -> Response {
    done.map_or_else(Response::Error, into)
}

pub(crate) fn count(number: usize) -> u32 {
    u32::try_from(number).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
