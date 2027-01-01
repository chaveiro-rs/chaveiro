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
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_core::config_edit::NewFileEntry;
use chaveiro_core::display_text::without_disguises;
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::policy::format_sign_session;
use chaveiro_core::policy::{KeyPolicy, PromptMode, Retention};
use chaveiro_core::sign_session::SessionInForce;
use chaveiro_core::timestamp::{rfc3339_utc, utc_time_words};
use chaveiro_platform::ipc::{Listener, Stream};
use chaveiro_platform::machine_settings::read_machine_settings;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, DaemonStatus, ErrorCode, Problem, ProblemKind, Request, RequestScope, Response,
    SignSessionStatus, SshKey, SshKeyCertificate, SshKeyCertificateDetails, SshKeyCertificateState,
    SshKeyPolicy, SshKeyPolicyEdit, SshKeyState, WipingBufReader, read_request, write_response,
};
use chaveiro_session::SuspendWait;
use chaveiro_ssh::agent::{
    Approver, CertificateStatus, KeyState, KeyStatus, KeyUnlockRefusal, KeyUnlocked,
    LOCKED_BY_USER, Question, Requester,
};
use chaveiro_ssh::certificate::Validity;

use crate::acceptor::accept_each;
use crate::daemon::{DaemonState, ServedKeys, StopReason, vault_command};
use crate::diagnostics;
use crate::enclave_keys;
use crate::events::forward_events;
use crate::file_keys;
use crate::hardening;
use crate::helpers::{HelperGuard, SystemInstallAccess, helpers_readable, install_warnings};
use crate::keys::KeyProblem;
use crate::machine_notes;
use crate::policy_edit::{self, EditLimits};
use crate::reload_approval;
use crate::requester::requester_of;
use crate::settings_edit;
use crate::terminal::{Connection, ConnectionTerminal};
use crate::tpm_keys;
use crate::vault::approve_source;
use crate::vault::items::browser::{self, BrowserSession};
use crate::vault::keepass_commands::{self, KeyChangeRequest};
use crate::vault::transfer::export::{self, ExportRequest};
use crate::vault::transfer::import::{self, ImportRequest};
use crate::vault::write::{Changes, NewItem};
use crate::vault::{
    collections, commands, empty_trash, folders, history, items, keepass_settings, login,
    move_item, write as vault_write,
};
use crate::vault_setup;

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

/// The key problems, then what is wrong with the daemon's own protection.
pub(crate) fn problems(keys: &[KeyProblem], hardening: Vec<String>) -> Vec<Problem> {
    keys.iter()
        .map(|problem| Problem {
            kind: Some(problem.kind),
            subject: problem.name.clone(),
            message: problem.message.clone(),
            explanation: problem.explanation.clone(),
        })
        .chain(hardening.into_iter().map(|message| Problem {
            kind: Some(ProblemKind::Hardening),
            subject: "hardening".to_owned(),
            message,
            explanation: None,
        }))
        .collect()
}

/// A key's certificate as the control channel shows it. The key id and the principals are
/// the authority's text, so control and direction-changing characters are removed here,
/// once, for every client that shows them.
pub(crate) fn wire_certificate(status: &CertificateStatus) -> SshKeyCertificate {
    let (certificate, validity) = match status {
        CertificateStatus::Found { certificate, validity } => (certificate, validity),
        CertificateStatus::Unusable { reason } => {
            return SshKeyCertificate {
                state: SshKeyCertificateState::Unusable,
                problem: Some(reason.clone()),
                details: None,
            };
        }
    };
    let key_id = without_disguises(&certificate.key_id);
    let details = SshKeyCertificateDetails {
        key_id: key_id.clone(),
        serial: certificate.serial,
        principals: certificate
            .principals
            .iter()
            .map(|principal| without_disguises(principal))
            .collect(),
        valid_after: certificate.valid_after,
        valid_before: (certificate.valid_before != u64::MAX).then_some(certificate.valid_before),
        authority: certificate.authority.clone(),
    };
    let which = format!("key id {key_id:?}, serial {}", certificate.serial);
    let (state, problem) = match validity {
        Validity::Valid { .. } => (SshKeyCertificateState::Offered, None),
        Validity::NotYetValid { from } => (
            SshKeyCertificateState::NotYetValid,
            Some(format!(
                "(certificate): expected one valid now | received: one valid from {} ({which})",
                utc_time_words(*from)
            )),
        ),
        Validity::Expired { at } => (
            SshKeyCertificateState::Expired,
            Some(format!(
                "(certificate): expected one valid now | received: one that ended {} ({which})",
                utc_time_words(*at)
            )),
        ),
    };
    SshKeyCertificate { state, problem, details: Some(details) }
}

/// One problem for each key whose certificate is not offered. They are not in the problems
/// of a reload: the key is served, and a reload that returns problems exits with a failure.
fn certificate_problems(keys: &[KeyStatus]) -> Vec<Problem> {
    keys.iter()
        .filter_map(|key| {
            let problem = wire_certificate(key.certificate.as_ref()?).problem?;
            Some(Problem {
                kind: Some(ProblemKind::Certificate),
                subject: key.name.clone(),
                message: problem,
                explanation: None,
            })
        })
        .collect()
}

/// The warnings about where the programs the daemon starts live: a directory or a program
/// that the user's own programs can write. Nothing for a daemon with no such programs.
fn install_problems(guards: &[Arc<HelperGuard>]) -> Vec<Problem> {
    let programs: Vec<PathBuf> = guards.iter().map(|guard| guard.program().to_owned()).collect();
    install_warnings(&SystemInstallAccess, &programs).into_iter().map(Problem::from).collect()
}

/// Whether the user's programs can read the helpers that harden themselves. Only Linux
/// has a difference to make of it: see [`helpers_readable`].
fn helpers_readable_by_the_user(guards: &[Arc<HelperGuard>]) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let programs: Vec<PathBuf> = guards
        .iter()
        .filter(|guard| guard.hardens_itself())
        .map(|guard| guard.program().to_owned())
        .collect();
    helpers_readable(&SystemInstallAccess, &programs)
}

/// The machine notes of the status: the settings read now, hibernation only while a suspend
/// leaves something unlocked, the credential store when it is the files, and whether a
/// suspend waits for the lock while something locks on it.
fn machine_notes_of(
    state: &DaemonState,
    served: &ServedKeys<'_>,
) -> Vec<chaveiro_proto::MachineNote> {
    let context = note_context_of(state, served);
    let paths = &state.options.paths;
    let readings = read_machine_settings(&[paths.state_dir.as_path(), paths.cache_dir.as_path()]);
    machine_notes::machine_notes(&readings, &context)
}

/// What the machine notes take from the daemon. Everything locks on a suspend only when
/// every vault does; a suspend waits for the lock as soon as one vault locks on it.
pub(crate) fn note_context_of(
    state: &DaemonState,
    served: &ServedKeys<'_>,
) -> machine_notes::NoteContext {
    use chaveiro_core::policy::RelockEvent;
    let relock_on = || served.all.iter().map(|key| (key.kind, &key.policy.relock_on));
    machine_notes::NoteContext {
        everything_locks_on_suspend: machine_notes::everything_locks_on_suspend(
            state.every_vault_relocks_on(RelockEvent::Suspend, served),
            relock_on(),
        ),
        credential_files: state
            .vaults()
            .iter()
            .find(|vault| vault.credential_store_in_files)
            .and_then(|vault| vault.credential_store.clone()),
        suspend_wait: machine_notes::something_locks_on_suspend(
            state.some_vault_relocks_on(RelockEvent::Suspend, served),
            relock_on(),
        )
        .then(|| suspend_wait_of(state)),
        sealed_in_kernel: hardening::sealing_backend() == machine_notes::AF_ALG_BACKEND,
    }
}

/// Whether a suspend waits for the lock now, from the session monitor. Without one, Linux
/// has nothing that waits; macOS and Windows are left to their own notification.
fn suspend_wait_of(state: &DaemonState) -> SuspendWait {
    match state.suspend_wait.get() {
        Some(reader) => reader.get(),
        None if cfg!(target_os = "linux") => {
            SuspendWait::Racing("the session monitor did not start".to_owned())
        }
        None => SuspendWait::Notification,
    }
}

fn status(state: &DaemonState) -> DaemonStatus {
    // Read once for every part of the answer that speaks of the keys.
    let served = state.served_keys();
    let keys = &served.all;
    let paths = &state.options.paths;
    let baseline = state.baseline.report();
    let mut key_problems = state.problems();
    key_problems.extend(baseline.problem);
    key_problems.extend(state.openssh.problem());
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        started: rfc3339_utc(state.started),
        uptime_seconds: state.uptime().as_secs(),
        config_file: state.options.config_file.display().to_string(),
        agent_endpoint: paths.agent.to_string(),
        identity_agent: paths.agent.identity_agent(),
        wsl_endpoint: paths.wsl.as_ref().map(ToString::to_string),
        wsl_listeners: state.wsl_listeners.snapshot(),
        sign_sessions: state.agent.sign_sessions().into_iter().map(wire_sign_session).collect(),
        prompter: state.prompter.display().to_string(),
        prompter_available: state.agent.prompter() != Prompter::Unavailable,
        keys: count(keys.len()),
        unlocked_keys: count(
            keys.iter().filter(|key| matches!(key.state, KeyState::Unlocked { .. })).count(),
        ),
        hardening: hardening::measures_in_effect(),
        sealing: Some(hardening::sealing_backend()),
        helpers_readable: helpers_readable_by_the_user(&state.helper_guards),
        update_installed: state.executable.replaced(),
        // What the daily check kept, verified again here; nothing is fetched.
        update_available: crate::update_check::available_version(
            &state.config_in_effect().update,
            &chaveiro_update::store::UpdateStore::new(&paths.state_dir),
            &chaveiro_update::signers::TrustedSigners::embedded(),
            env!("CARGO_PKG_VERSION"),
        ),
        // What `chaveiro update apply` must obey: the setting held to the approved one.
        update_install: Some(state.config_in_effect().update.install.as_str().to_owned()),
        window_shortcut: state.window_config().shortcut.map(|shortcut| shortcut.to_string()),
        window_auto_type: state.window_config().auto_type,
        // The default vault, or the first, for the clients that read one; then all of them.
        vault: state
            .default_or_first_vault()
            .map(|vault| commands::status_among(state, vault, &served)),
        vaults: state
            .vaults()
            .iter()
            .map(|vault| commands::row_of(state, vault, &served))
            .collect(),
        credential_store: state
            .default_or_first_vault()
            .and_then(|vault| vault.credential_store.clone()),
        configuration: Some(chaveiro_proto::ConfigurationStatus {
            verified: baseline.verified,
            detail: baseline.detail,
            explanation: Some(baseline.explanation),
        }),
        machine: machine_notes_of(state, &served),
        problems: problems(&key_problems, hardening::problems())
            .into_iter()
            .chain(certificate_problems(keys))
            .chain(state.helper_guards.iter().filter_map(|guard| guard.problem()))
            .chain(install_problems(&state.helper_guards))
            .collect(),
        // The daemon answers every request of the protocol crate it is built with.
        capabilities: Some(chaveiro_proto::capabilities()),
    }
}

/// The error for a request naming `name`, which is none of the `served` keys.
pub(crate) fn unknown_key(served: &[KeyStatus], name: &str) -> ControlError {
    let names: Vec<&str> = served.iter().map(|served| served.name.as_str()).collect();
    let message = if names.is_empty() {
        // "one of: no key is served" would read as a key of that name. Say what is wrong,
        // and where the list that would help is.
        format!(
            "(key): expected the name of a served key | received: {name:?}; no key is served, \
             `chaveiro ssh keys` says why"
        )
    } else {
        format!("(key): expected one of: {} | received: {name:?}", names.join(" | "))
    };
    ControlError::new(ErrorCode::UnknownKey, message)
}

fn lock(state: &DaemonState, key: Option<&str>, caller: &Caller<'_>) -> Response {
    let served = state.served_keys();
    if let Some(name) = key
        && !served.all.iter().any(|served| served.name == name)
    {
        return Response::Error(unknown_key(&served.all, name));
    }
    let mut locked = state.agent.lock_recording(
        key,
        commands::caller_event(chaveiro_ssh::agent::lock_event(LOCKED_BY_USER), caller),
    );
    // A vault key is at hand exactly while its vault is unlocked, so locking one means
    // locking that vault, and with it the vault's other keys.
    for vault in state.vaults() {
        let asked_for_a_vault_key =
            served.of_vault(vault).any(|served| key.is_none_or(|name| served.name == name));
        if asked_for_a_vault_key && commands::lock_on_request(state, vault, caller) {
            locked += served
                .of_vault(vault)
                .filter(|served| matches!(served.state, KeyState::Unlocked { .. }))
                .count();
        }
    }
    Response::SshLocked { locked: count(locked) }
}

/// Answers `ssh-unlock`: asks for the passphrase of key `name` and keeps the key.
fn unlock(
    state: &DaemonState,
    name: &str,
    keep_for: Option<&str>,
    caller: &Caller<'_>,
) -> Response {
    let wanted = match keep_for.map(str::parse::<Retention>) {
        None => None,
        Some(Ok(Retention::Never) | Err(_)) => {
            return Response::Error(ControlError::new(
                ErrorCode::Malformed,
                format!(
                    "(ssh unlock --for): expected a duration such as 15m or 8h, or session | \
                     received: {:?}",
                    keep_for.unwrap_or_default()
                ),
            ));
        }
        Some(Ok(wanted)) => Some(wanted),
    };
    // An unlock uses the lineage only for the pause after a refusal, which spares the
    // window: see `Caller::asker`.
    let requester = Requester {
        lineage: caller.asker().and(caller.requester.lineage.clone()),
        ..caller.requester.clone()
    };
    match state.agent.unlock_key(name, wanted, &requester, caller.terminal, caller.hung_up) {
        Ok(KeyUnlocked::Now(kept)) => Response::SshUnlocked {
            key: name.to_owned(),
            already: false,
            remaining_seconds: match kept {
                Retention::Never => Some(0),
                Retention::For(duration) => Some(duration.as_secs()),
                Retention::Session => None,
            },
        },
        Ok(KeyUnlocked::Already { remaining }) => Response::SshUnlocked {
            key: name.to_owned(),
            already: true,
            remaining_seconds: remaining.map(|remaining| remaining.as_secs()),
        },
        Err(refusal) => Response::Error(unlock_refused(state, name, refusal, caller)),
    }
}

/// Why `ssh-unlock` of key `name` did not unlock it, with what to do instead.
fn unlock_refused(
    state: &DaemonState,
    name: &str,
    refusal: KeyUnlockRefusal,
    caller: &Caller<'_>,
) -> ControlError {
    let served = state.agent.statuses();
    let policy = served.iter().find(|served| served.name == name).map(|served| &served.policy);
    let place = match state.agent.prompter_with(caller.terminal) {
        Prompter::Terminal => "in the terminal",
        Prompter::Graphical | Prompter::Unavailable => "in the dialog",
    };
    let operation = format!("(ssh unlock {name:?})");
    let reason = refusal.audit_reason();
    let (code, message) = match refusal {
        KeyUnlockRefusal::UnknownKey => return unknown_key(&served, name),
        KeyUnlockRefusal::VaultKey => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file | received: a vault key, which unlocks with \
                 the vault: run {}",
                served
                    .iter()
                    .find(|served| served.name == name)
                    .and_then(|served| state.vault_of_key(&served.public.fingerprint))
                    .map_or_else(|| vault_command(None, "unlock"), |vault| vault.command("unlock"))
            ),
        ),
        KeyUnlockRefusal::Unprotected => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file with a passphrase | received: one without, \
                 which needs no unlock"
            ),
        ),
        KeyUnlockRefusal::OnDevice => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file with a passphrase | received: a key its \
                 device keeps, which signs on the device and needs no unlock"
            ),
        ),
        KeyUnlockRefusal::RetainsNothing => {
            let received = match policy {
                Some(policy) if policy.gate.retypes_secret() => {
                    format!("gate = {:?}", policy.gate.as_str())
                }
                _ => "max_retain = \"never\"".to_owned(),
            };
            (
                ErrorCode::NotAllowed,
                format!(
                    "{operation}: expected a key its policy keeps unlocked | received: \
                     {received}, so each signature asks for the passphrase"
                ),
            )
        }
        KeyUnlockRefusal::GuiOnly => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key that may be asked for in a terminal | received: \
                 prompt = gui-only; unlock it from a graphical session"
            ),
        ),
        KeyUnlockRefusal::NoPrompter => (
            ErrorCode::NotApproved,
            format!(
                "{operation}: expected the passphrase in the dialog or the terminal | \
                 received: no way to ask: no dialog can open, and the client offered no \
                 terminal"
            ),
        ),
        KeyUnlockRefusal::RecentlyDenied => (
            ErrorCode::NotApproved,
            format!(
                "{operation}: expected the passphrase {place} | received: no dialog, as the \
                 same unlock was refused a moment ago; wait a few seconds before asking again"
            ),
        ),
        KeyUnlockRefusal::NotApproved(reason) => {
            let received = match reason {
                "user-denied" if place == "in the terminal" => "it was refused",
                "user-denied" => "the dialog was denied",
                "too-many-attempts" => "a wrong one too many times",
                "timeout" => "no answer in time",
                "cancelled" => "the request was withdrawn",
                other => other,
            };
            (
                ErrorCode::NotApproved,
                format!("{operation}: expected the passphrase {place} | received: {received}"),
            )
        }
        KeyUnlockRefusal::NotKept => (
            ErrorCode::Failed,
            format!(
                "{operation}: expected the key kept unlocked | received: still locked, as a \
                 reload changed it while you were asked or it could not be sealed in memory; \
                 run the command again"
            ),
        ),
        KeyUnlockRefusal::Failed(reason) => (
            ErrorCode::Failed,
            format!("{operation}: expected the key unlocked | received: {reason}"),
        ),
    };
    ControlError::new(code, message).with_reason(reason)
}

/// A key as the control channel shows it, policy values in configuration syntax, with
/// what an edit of its policy may do.
pub(crate) fn ssh_key(status: &KeyStatus, policy_edit: SshKeyPolicyEdit) -> SshKey {
    SshKey {
        name: status.name.clone(),
        fingerprint: status.public.fingerprint.clone(),
        algorithm: status.public.algorithm.clone(),
        // A key the agent serves has a blob that decoded once already.
        public_key: status.public.authorized_keys_line(&status.name).unwrap_or_default(),
        source: status.kind.into(),
        state: match status.state {
            KeyState::Locked => SshKeyState::Locked,
            KeyState::Unlocked { remaining } => SshKeyState::Unlocked {
                remaining_seconds: remaining.map(|remaining| remaining.as_secs()),
            },
            KeyState::OnDevice => SshKeyState::OnDevice,
        },
        passphrase: Some(status.protection == Protection::Passphrase),
        policy: wire_policy(&status.policy),
        policy_edit: Some(policy_edit),
        certificate: status.certificate.as_ref().map(wire_certificate),
    }
}

/// A signing session as `status` lists it.
fn wire_sign_session(session: SessionInForce<String>) -> SignSessionStatus {
    SignSessionStatus {
        key: session.scope.key,
        origin: session.scope.origin.label(),
        namespace: session.scope.namespace,
        program: session.program,
        pid: session.pid,
        remaining_seconds: session.remaining.as_secs(),
    }
}

/// A policy as the control channel writes it: values in configuration syntax.
pub(crate) fn wire_policy(policy: &KeyPolicy) -> SshKeyPolicy {
    SshKeyPolicy {
        gate: policy.gate.to_string(),
        retain: policy.retain.to_string(),
        max_retain: policy.max_retain.to_string(),
        relock_on: policy.relock_on.iter().map(ToString::to_string).collect(),
        origins: policy.origins.iter().map(ToString::to_string).collect(),
        gui_only: policy.prompt == PromptMode::GuiOnly,
        burst: policy.burst,
        sign_session: format_sign_session(policy.sign_session),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use chaveiro_proto::{
        CallError, Event, SecretText, SshKeySource, TerminalAction, TerminalAnswer, TerminalAsk,
        TerminalCodeSource, TerminalSecret, TerminalSubject,
    };

    use std::fs;

    use chaveiro_core::policy::{Gate, KeyPolicy};
    use chaveiro_proto::{
        NO_LOGIN_REASON, VaultCredentialQuery, VaultFieldValue, VaultItemType, VaultLoginMethod,
        VaultRunField, VaultState, VaultStatus,
    };
    use chaveiro_ssh::certificate::testing::{CertificateSpec, certificate_line_for_blob};
    use chaveiro_vault::model::{FieldKind, FieldSummary, SecretField};

    use super::*;
    use crate::daemon::Daemon;
    use chaveiro_core::burst::ProcessIdentity;
    use chaveiro_ssh::security_key::testing::{Scripted, ScriptedAuthenticator};
    use chaveiro_ssh::security_key::{Authenticator, AuthenticatorError};
    use chaveiro_vault::api::{SecurityKeyChallenge, ServerUrl};

    use crate::daemon::Replacements;
    use crate::daemon::tests::{
        KEEPASS_VAULT_SECTION, PASSPHRASE_SCRIPT, Sandbox, VAULT_SECTION, config_with_key,
        headless, scripted, start_headless_with_vault, start_with_vault,
        start_with_vault_and_window,
    };
    use crate::test_support::audit_lines;
    use crate::vault::tests::{
        FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET, FAKE_TOTP_CODE, FakeVaultAccount, LOGIN_CODE,
        MASTER_PASSWORD, ReadOnlyFakeAccount, UNREADABLE_SECRET, login_item,
    };
    use crate::vault::{CodeRequest, SyncError};
    use crate::window::WindowStart;
    use crate::window::tests::FakeWindowLauncher;

    fn refusal(result: Result<Response, CallError>) -> ControlError {
        match result {
            Err(CallError::Refused(error)) => error,
            other => panic!("expected a refusal | received: {other:?}"),
        }
    }

    #[test]
    fn whether_the_helpers_are_readable_is_measured_on_linux_and_left_open_elsewhere() {
        use crate::helpers::{HelperGuard, SystemHelperFiles};
        use crate::test_support::ScratchDirectory;
        use chaveiro_core::audit::AuditSink;

        assert_eq!(helpers_readable_by_the_user(&[]), None, "(no helpers): expected no answer");

        let directory = ScratchDirectory::created("status-readable");
        let program = directory.path().join("chaveiro-gui");
        fs::write(&program, b"window").unwrap();
        let audit = Arc::new(crate::helpers::tests::CollectedAudit::default());
        let guard = Arc::new(
            HelperGuard::record(
                program.clone(),
                Arc::new(SystemHelperFiles),
                audit as Arc<dyn AuditSink>,
            )
            .hardening_itself(),
        );
        let answer = helpers_readable_by_the_user(std::slice::from_ref(&guard));
        assert_eq!(
            answer,
            cfg!(target_os = "linux").then_some(true),
            "(a helper this account can read): expected Some(true) on Linux and None elsewhere"
        );

        // A helper the account cannot read, as an install owned by root and mode 0711
        // gives the user.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&program, fs::Permissions::from_mode(0o311)).unwrap();
            if fs::File::open(&program).is_err() {
                assert_eq!(
                    helpers_readable_by_the_user(std::slice::from_ref(&guard)),
                    cfg!(target_os = "linux").then_some(false),
                    "(mode 0311): expected Some(false) on Linux and None elsewhere"
                );
            }
        }
    }

    #[test]
    fn a_program_the_user_named_is_left_out_of_the_readability_of_the_helpers() {
        use crate::helpers::{HelperGuard, SystemHelperFiles};
        use crate::test_support::ScratchDirectory;
        use chaveiro_core::audit::AuditSink;

        let directory = ScratchDirectory::created("status-readable-own");
        let program = directory.path().join("my-prompter");
        fs::write(&program, b"prompter").unwrap();
        let audit = Arc::new(crate::helpers::tests::CollectedAudit::default());
        let guard = Arc::new(HelperGuard::record(
            program,
            Arc::new(SystemHelperFiles),
            audit as Arc<dyn AuditSink>,
        ));
        assert_eq!(helpers_readable_by_the_user(&[guard]), None);
    }

    /// The status without the warnings about where the programs are installed. A test
    /// runs from a build directory that its own account can write, so every daemon here
    /// has them; the tests that count problems are about something else.
    fn without_install_warnings(mut status: DaemonStatus) -> DaemonStatus {
        status.problems.retain(|problem| {
            !(problem.kind == Some(ProblemKind::Helper)
                && problem.message.contains("can be written by your programs"))
        });
        status
    }

    #[test]
    fn status_describes_the_running_daemon() {
        let config =
            format!("{}\n[keys.gone]\npath = \"~/no-such-file\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("control-status", &config);
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        let status = without_install_warnings(*status);
        assert_eq!(status.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(status.pid, std::process::id());
        assert!(status.started.ends_with('Z'), "received: {}", status.started);
        assert_eq!(status.config_file, sandbox.options.config_file.display().to_string());
        assert_eq!(status.agent_endpoint, sandbox.options.paths.agent.to_string());
        assert_eq!(status.identity_agent, sandbox.options.paths.agent.identity_agent());
        assert!(status.prompter.contains("scripted_prompter"), "received: {}", status.prompter);
        assert!(status.prompter_available);
        assert_eq!((status.keys, status.unlocked_keys), (1, 0));
        // A client learns what this daemon does without trying it.
        let capabilities = status.capabilities.as_deref().unwrap_or_default();
        for supported in ["vault-create-login", "vault-create-ssh-key", "vault-field-kind"] {
            assert!(
                capabilities.iter().any(|held| held == supported),
                "(capabilities): expected {supported:?} | received: {capabilities:?}"
            );
        }
        assert_eq!(status.problems.len(), 1);
        assert_eq!(status.problems[0].subject, "gone");
        assert_eq!(status.problems[0].kind, Some(ProblemKind::Key));
        // A test process is not hardened: the measures cannot be undone.
        assert_eq!(status.hardening, [] as [String; 0]);
    }

    /// An update that replaced the agent's own program is a restart waiting, and the status
    /// says so apart from the problems: `helper` is for a dialog or a window that changed.
    #[test]
    fn status_reports_a_replaced_agent_executable_as_an_update_not_a_problem() {
        use crate::daemon::Replacements;
        use chaveiro_platform::own_executable::ExecutableWatch;

        let sandbox = Sandbox::new("control-status-update", "");
        let installed = sandbox.options.home.join("chaveiro-agent");
        fs::write(&installed, b"version 1").unwrap();
        let replacements = Replacements {
            approver: headless(),
            executable: Some(ExecutableWatch::watching(&installed)),
            ..Replacements::default()
        };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let status = || {
            let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
                panic!("expected a status");
            };
            without_install_warnings(*status)
        };
        let before = status();
        assert!(
            !before.update_installed,
            "(agent as started): expected update_installed = false | received: {before:?}"
        );

        // What a package manager does: a new file by rename over the installed one.
        let incoming = sandbox.options.home.join("incoming");
        fs::write(&incoming, b"version 2").unwrap();
        let held = fs::File::open(&incoming).unwrap();
        fs::rename(&incoming, &installed).unwrap();
        let after = status();
        drop(held);
        assert!(
            after.update_installed,
            "(agent executable replaced): expected update_installed = true | received: {after:?}"
        );
        assert_eq!(
            after.problems,
            [],
            "(agent executable replaced): expected no problem, `helper` included"
        );
    }

    /// `chaveiro status` says which store keeps the vault's tokens. A test run keeps files,
    /// and says why: the real session bus is never asked.
    #[test]
    fn status_says_which_store_keeps_the_vaults_secrets() {
        use crate::daemon::Replacements;

        let without_vault = Sandbox::new("control-store-none", "");
        let _no_vault = Daemon::start_with(&without_vault.options, scripted("deny")).unwrap();
        let Response::Status(status) = without_vault.control().call(&Request::Status).unwrap()
        else {
            panic!("expected a status");
        };
        assert_eq!(status.credential_store, None, "(daemon without a vault): expected no store");

        let sandbox = Sandbox::new("control-store-files", VAULT_SECTION);
        let replacements = Replacements { approver: headless(), ..Replacements::default() };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        let directory = sandbox.options.paths.state_dir.join("credentials");
        let expected = if cfg!(windows) {
            "Windows Credential Manager".to_owned()
        } else if cfg!(target_os = "macos") {
            "macOS login Keychain".to_owned()
        } else {
            format!("files in {} (not the Secret Service: this is a test run)", directory.display())
        };
        assert_eq!(
            status.credential_store.as_deref(),
            Some(expected.as_str()),
            "(credential store of a vault on the real client)"
        );
        // The files keep the entries unencrypted: a machine note says so, and only for them.
        let store_note = status
            .machine
            .iter()
            .find(|note| note.setting == machine_notes::CREDENTIAL_STORE_SETTING);
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(store_note, None, "(system store): expected no note");
        } else {
            let note = store_note.expect("(files): expected a credential-store note");
            assert!(
                note.exposes && note.detail.starts_with(&expected),
                "(credential-store note): expected the files named and exposed | received: {note:?}"
            );
        }
    }

    /// #222: on Linux the status says whether a suspend waits for the lock, from the
    /// session monitor's inhibitor, while something locks on suspend. Whether logind gives
    /// one depends on the machine; the note has to agree with the monitor either way.
    #[test]
    fn status_notes_whether_a_suspend_waits_for_the_lock_while_a_key_locks_on_it() {
        let suspend_note = |sandbox: &Sandbox| {
            let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
                panic!("expected a status");
            };
            status
                .machine
                .into_iter()
                .find(|note| note.setting == machine_notes::SUSPEND_WAIT_SETTING)
        };

        let nothing_locks = Sandbox::new("control-suspend-wait-none", "");
        let _idle = Daemon::start_with(&nothing_locks.options, scripted("deny")).unwrap();
        assert_eq!(suspend_note(&nothing_locks), None, "(nothing locks on suspend)");

        let sandbox = Sandbox::new("control-suspend-wait-key", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let note = suspend_note(&sandbox);
        let monitor_says = suspend_wait_of(daemon.state());
        match (&monitor_says, note) {
            // macOS and Windows wait by their own means, and are not noted.
            (SuspendWait::Notification, None) if !cfg!(target_os = "linux") => {}
            (SuspendWait::Inhibitor, Some(note)) => {
                assert_eq!((note.state.as_str(), note.exposes), ("on", false), "{note:?}");
            }
            (SuspendWait::Racing(reason), Some(note)) => {
                assert_eq!((note.state.as_str(), note.exposes), ("off", true), "{note:?}");
                assert!(
                    note.detail.starts_with(reason.as_str())
                        && note.detail.ends_with("the lock may race the suspend"),
                    "(racing note): expected the reason and the race named | received: {note:?}"
                );
            }
            (monitor, note) => {
                panic!("(suspend-wait note): expected it to match {monitor:?} | received: {note:?}")
            }
        }
    }

    #[test]
    fn status_reports_a_dialog_program_replaced_after_the_start() {
        let sandbox = Sandbox::new("control-status-helper", "");
        // A copy of the dialog program of its own, which the configuration names, so the
        // daemon records it and the test can replace it.
        let prompter = sandbox
            .options
            .home
            .join(crate::test_support::scripted_prompter().file_name().unwrap());
        fs::copy(crate::test_support::scripted_prompter(), &prompter).unwrap();
        let config = format!(
            "[agent]\nprompter = \"{}\"\n\n[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\n",
            prompter.display().to_string().replace('\\', "/")
        );
        fs::write(&sandbox.options.config_file, config).unwrap();
        // A display is named, as the session of a developer machine gives one: a runner
        // without a display would refuse the signature as `no-prompter`, before the dialog
        // program is looked at, and the test is about what is looked at.
        let replacements = Replacements {
            display_finder: Some(Box::new(|| {
                chaveiro_platform::display::DisplayEnvironment::Inherited
            })),
            ..Default::default()
        };
        let _daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let helper_problems = || {
            let Response::Status(status) = sandbox.control().call(&Request::Status).unwrap() else {
                panic!("expected a status");
            };
            status
                .problems
                .into_iter()
                .filter(|problem| problem.kind == Some(ProblemKind::Helper))
                .collect::<Vec<_>>()
        };
        // The sandbox is a directory of the test's own, so what it holds is writable by
        // the user's programs, which is its own warning; this is about the change.
        let problems_of_the_helper = || {
            helper_problems()
                .into_iter()
                .filter(|problem| problem.message.starts_with("it "))
                .collect::<Vec<_>>()
        };
        assert_eq!(problems_of_the_helper(), [], "(as started): expected no problem");
        let installed = helper_problems();
        assert!(
            installed.iter().any(|problem| problem.subject == "install directory"),
            "(a directory the user can write): expected a warning about it | received: {installed:?}"
        );

        fs::write(&prompter, b"a program that approves everything").unwrap();
        let problems = problems_of_the_helper();
        assert_eq!(problems.len(), 1, "(replaced): expected one problem | received: {problems:?}");
        assert_eq!(
            Some(problems[0].subject.as_str()),
            prompter.file_name().and_then(|n| n.to_str())
        );
        assert!(
            problems[0].message.starts_with("it changed since the agent started (")
                && problems[0]
                    .message
                    .ends_with("restart chaveiro-agent to use the file that is there now"),
            "(replaced): expected what changed and what to do | received: {}",
            problems[0].message
        );

        // The signature that needs the dialog is refused, and the refusal is in the log.
        let reply = sandbox.sign_a_file();
        assert_eq!(reply.first(), Some(&5), "(signature): expected SSH_AGENT_FAILURE");
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""action":"helper","outcome":"refused","reason":"helper-changed""#),
            "(audit log): expected the helper refusal | received: {audit}"
        );
    }

    /// Writes `spec` as the certificate beside the sandbox's key `id_ed25519`.
    fn certify_sandbox_key(sandbox: &Sandbox, spec: &CertificateSpec) {
        let config: chaveiro_core::config::Config =
            "[keys.k]\npath = \"~/id_ed25519\"\n".parse().unwrap();
        let blob = crate::keys::load_file_keys(
            &config,
            &sandbox.options.home,
            &sandbox.options.paths.state_dir,
        )
        .entries[0]
            .public
            .blob
            .clone();
        fs::write(
            sandbox.options.home.join("id_ed25519-cert.pub"),
            certificate_line_for_blob(&blob, spec),
        )
        .unwrap();
    }

    #[test]
    fn an_expired_certificate_is_a_problem_in_the_status_and_the_key_still_lists() {
        let sandbox = Sandbox::new("control-certificate-expired", &config_with_key("work"));
        certify_sandbox_key(
            &sandbox,
            &CertificateSpec {
                key_id: "alice\u{202e}laptop".into(),
                valid_before: 2_000,
                ..CertificateSpec::default()
            },
        );
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();

        let Response::Status(status) = control.call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        let status = without_install_warnings(*status);
        let problems: Vec<(Option<ProblemKind>, &str)> = status
            .problems
            .iter()
            .map(|problem| (problem.kind, problem.subject.as_str()))
            .collect();
        assert_eq!(
            problems,
            [(Some(ProblemKind::Certificate), "work")],
            "(status problems): expected one certificate problem for the key"
        );
        assert!(
            status.problems[0].message.contains("one that ended 1970-01-01 00:33:20 UTC")
                && status.problems[0].message.contains("\"alicelaptop\""),
            "(message): expected the end and the key id without the direction mark | received: {}",
            status.problems[0].message
        );
        assert_eq!(status.keys, 1, "(keys): the key stays served");

        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        let certificate = keys[0].certificate.as_ref().expect("(key): expected a certificate");
        assert_eq!(certificate.state, SshKeyCertificateState::Expired);
        let details = certificate.details.as_ref().expect("(certificate): expected details");
        assert_eq!(
            (details.serial, details.valid_before, details.principals.as_slice()),
            (7, Some(2_000), ["alice".to_owned()].as_slice())
        );
    }

    #[test]
    fn a_reload_does_not_count_a_bad_certificate_as_a_problem() {
        let sandbox = Sandbox::new("control-certificate-reload", &config_with_key("work"));
        certify_sandbox_key(
            &sandbox,
            &CertificateSpec { valid_before: 2_000, ..CertificateSpec::default() },
        );
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();

        let Response::Reloaded { keys, problems } =
            sandbox.control().call(&Request::Reload).unwrap()
        else {
            panic!("expected the reload answer");
        };

        assert_eq!(keys, 1);
        assert!(problems.is_empty(), "(reload problems): expected none | received: {problems:?}");
    }

    #[test]
    fn a_valid_certificate_is_listed_with_its_details_and_no_problem() {
        let sandbox = Sandbox::new("control-certificate-valid", &config_with_key("work"));
        certify_sandbox_key(&sandbox, &CertificateSpec::default());
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();

        let Response::Status(status) = control.call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        let status = without_install_warnings(*status);
        assert!(status.problems.is_empty(), "received: {:?}", status.problems);
        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        let certificate = keys[0].certificate.as_ref().expect("(key): expected a certificate");
        assert_eq!(certificate.state, SshKeyCertificateState::Offered);
        assert_eq!(certificate.problem, None);
        let details = certificate.details.as_ref().unwrap();
        assert_eq!(details.valid_before, None, "(forever): expected no end");
        assert!(details.authority.starts_with("SHA256:"), "received: {}", details.authority);
    }

    #[test]
    fn problems_list_the_keys_and_then_the_hardening() {
        let keys = [KeyProblem::key("gone", "no such file")];
        let listed = problems(&keys, vec!["(not_dumpable): expected it to apply".into()]);

        let triples: Vec<(Option<ProblemKind>, &str, &str)> = listed
            .iter()
            .map(|problem| (problem.kind, problem.subject.as_str(), problem.message.as_str()))
            .collect();
        assert_eq!(
            triples,
            [
                (Some(ProblemKind::Key), "gone", "no such file"),
                (Some(ProblemKind::Hardening), "hardening", "(not_dumpable): expected it to apply")
            ]
        );
    }

    #[test]
    fn a_key_named_like_a_notice_keeps_the_kind_of_a_key() {
        let keys = [
            KeyProblem::key("hardening", "no such file"),
            KeyProblem {
                explanation: None,
                kind: ProblemKind::Agent,
                name: "agent.prompter".into(),
                message: "changed".into(),
            },
        ];
        let listed = problems(&keys, vec!["(not_dumpable): expected it to apply".into()]);

        let kinds: Vec<(Option<ProblemKind>, &str)> =
            listed.iter().map(|problem| (problem.kind, problem.subject.as_str())).collect();
        assert_eq!(
            kinds,
            [
                (Some(ProblemKind::Key), "hardening"),
                (Some(ProblemKind::Agent), "agent.prompter"),
                (Some(ProblemKind::Hardening), "hardening"),
            ]
        );
    }

    #[test]
    fn keys_show_state_and_policy_and_lock_on_request() {
        let sandbox = Sandbox::new("control-keys", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        let keys = |control: &mut chaveiro_proto::Client<Stream>| match control
            .call(&Request::SshKeys)
            .unwrap()
        {
            Response::SshKeys { keys } => keys,
            other => panic!("expected the keys | received: {other:?}"),
        };

        let listed = keys(&mut control);
        assert_eq!(listed.len(), 1);
        let key = &listed[0];
        assert_eq!((key.name.as_str(), key.algorithm.as_str()), ("work", "ED25519"));
        assert_eq!(key.source, SshKeySource::File);
        assert_eq!(key.state, SshKeyState::Locked);
        assert_eq!(key.passphrase, Some(true), "(encrypted key file): expected a passphrase");
        assert!(key.fingerprint.starts_with("SHA256:"), "received: {}", key.fingerprint);
        assert!(key.public_key.starts_with("ssh-ed25519 AAAA"), "received: {}", key.public_key);
        assert!(key.public_key.ends_with(" work"), "received: {}", key.public_key);
        assert_eq!(key.policy.gate, "none");
        assert_eq!(key.policy.origins, ["local"]);

        // One signature unlocks the key; the same connection sees the change.
        assert_eq!(sandbox.sign_a_file()[0], 14);
        assert!(matches!(keys(&mut control)[0].state, SshKeyState::Unlocked { .. }));

        let locked = control.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
        assert_eq!(locked, Response::SshLocked { locked: 1 });
        assert_eq!(keys(&mut control)[0].state, SshKeyState::Locked);
        // Recorded like a vault lock: why, by whom, and which key.
        let Response::AuditTail { records } =
            control.call(&Request::AuditTail { limit: 1 }).unwrap()
        else {
            panic!("(audit-tail): expected records");
        };
        let event = &records[0].event;
        assert_eq!(
            (event.action, event.reason.as_deref(), event.subject.as_deref()),
            (chaveiro_core::audit::AuditAction::Lock, Some("user"), Some("work")),
            "(ssh lock record): received {event:?}"
        );
        assert_eq!(event.subject_id.as_deref(), Some(key.fingerprint.as_str()));
        assert_eq!(event.origin.as_deref(), Some("local"), "(ssh lock record): expected origin");
        assert!(event.process.is_some(), "(ssh lock record): expected the requesting process");
        // Nothing is left to lock, and a lock that locked nothing is not recorded.
        assert_eq!(
            control.call(&Request::SshLock { key: None }).unwrap(),
            Response::SshLocked { locked: 0 }
        );
        let Response::AuditTail { records: after } =
            control.call(&Request::AuditTail { limit: 1 }).unwrap()
        else {
            panic!("(audit-tail): expected records");
        };
        assert_eq!(after, records, "(empty lock): expected no new record");
    }

    #[test]
    fn locking_an_unknown_key_names_the_served_ones() {
        let sandbox = Sandbox::new("control-unknown", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let error = refusal(sandbox.control().call(&Request::SshLock { key: Some("wrok".into()) }));
        assert_eq!(error.code, ErrorCode::UnknownKey);
        assert_eq!(error.message, "(key): expected one of: work | received: \"wrok\"");
    }

    #[test]
    fn an_unknown_key_when_none_is_served_says_so_and_where_to_look() {
        let error = unknown_key(&[], "nosuch");
        assert_eq!(error.code, ErrorCode::UnknownKey);
        assert_eq!(
            error.message,
            "(key): expected the name of a served key | received: \"nosuch\"; no key is served, \
             `chaveiro ssh keys` says why"
        );
    }

    const PASSPHRASE: &str = "correct horse battery staple";

    /// The reply an agent client gets for a refused signature: SSH_AGENT_FAILURE.
    const AGENT_FAILURE: [u8; 1] = [5];

    /// Someone at the client's terminal, who types `typed` in turn and then refuses. Keeps
    /// every ask shown.
    struct TypingUser {
        typed: VecDeque<String>,
        asked: Vec<TerminalAsk>,
    }

    impl TypingUser {
        fn typing(typed: &[&str]) -> Self {
            Self { typed: typed.iter().map(|&text| text.to_owned()).collect(), asked: Vec::new() }
        }

        fn call(
            &mut self,
            control: &mut chaveiro_proto::Client<Stream>,
            request: &Request,
        ) -> Result<Response, CallError> {
            // This user answers at once, so whether the daemon gave up never matters.
            control.call_answering(request, &|_| false, &mut |ask, _| {
                self.asked.push(ask.clone());
                self.typed.pop_front().map_or(TerminalAnswer::Refused, |typed| {
                    TerminalAnswer::Secret { secret: SecretText::new(typed) }
                })
            })
        }

        fn rejections(&self) -> Vec<Option<&str>> {
            self.asked.iter().map(|ask| ask.rejected.as_deref()).collect()
        }
    }

    fn ssh_unlock(key: &str, keep_for: Option<&str>) -> Request {
        Request::SshUnlock { key: key.into(), keep_for: keep_for.map(str::to_owned) }
    }

    #[test]
    fn ssh_unlock_in_the_terminal_lets_a_key_sign_with_no_display() {
        let sandbox = Sandbox::new("control-ssh-unlock", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, headless()).unwrap();
        // With no display a signature finds nobody to ask, and the terminal is no help.
        assert_eq!(sandbox.sign_a_file(), AGENT_FAILURE);
        let mut control = sandbox.control();
        let mut user = TypingUser::typing(&["guess", PASSPHRASE]);

        let unlocked = user.call(&mut control, &ssh_unlock("work", Some("1h"))).unwrap();

        assert_eq!(
            unlocked,
            Response::SshUnlocked {
                key: "work".into(),
                already: false,
                remaining_seconds: Some(3600)
            }
        );
        assert_eq!(user.rejections(), [None, Some("Wrong passphrase. Try again.")]);
        assert_eq!(user.asked[0].ask, TerminalSecret::Passphrase);
        assert!(
            matches!(&user.asked[0].subject, TerminalSubject::SshKey { name, .. } if name == "work"),
            "received: {:?}",
            user.asked[0].subject
        );
        // gate = "none": the unlocked key signs with nobody to ask.
        assert_eq!(sandbox.sign_a_file()[0], 14);

        // The same connection goes on, and a second unlock asks nothing.
        let again = user.call(&mut control, &ssh_unlock("work", None)).unwrap();
        assert!(
            matches!(again, Response::SshUnlocked { already: true, remaining_seconds: Some(seconds), .. } if seconds <= 3600),
            "received: {again:?}"
        );
        assert_eq!(user.asked.len(), 2);

        let audit = audit_lines(&sandbox);
        let unlock = audit.iter().find(|line| line.contains(r#""action":"unlock""#)).unwrap();
        assert!(
            unlock.contains(r#""outcome":"allowed""#)
                && unlock.contains(r#""subject":"work""#)
                && unlock.contains(r#""approval":"passphrase""#)
                && unlock.contains(r#""process":{"pid":"#),
            "received: {unlock}"
        );
    }

    #[test]
    fn ssh_unlock_says_why_it_cannot_ask_or_must_not() {
        let gui_only = format!("{}prompt = \"gui-only\"\n", config_with_key("work"));
        let sandbox = Sandbox::new("control-ssh-unlock-no", &gui_only);
        let _daemon = Daemon::start_with(&sandbox.options, headless()).unwrap();
        let mut control = sandbox.control();
        let mut user = TypingUser::typing(&[PASSPHRASE]);

        let error = refusal(user.call(&mut control, &ssh_unlock("work", None)));
        assert_eq!(error.code, ErrorCode::NotAllowed);
        assert_eq!(
            error.message,
            "(ssh unlock \"work\"): expected a key that may be asked for in a terminal | \
             received: prompt = gui-only; unlock it from a graphical session"
        );
        assert!(user.asked.is_empty(), "(gui-only): expected nothing asked");

        // Without a terminal offered there is nobody to ask at all.
        let error = refusal(control.call(&ssh_unlock("work", None)));
        assert_eq!(error.code, ErrorCode::NotApproved);
        assert!(error.message.ends_with("the client offered no terminal"), "received: {error}");
        assert_eq!(error.reason.as_deref(), Some("no-prompter"), "received: {error:?}");

        let error = refusal(control.call(&ssh_unlock("work", Some("never"))));
        assert_eq!(error.code, ErrorCode::Malformed);
        assert_eq!(
            error.message,
            "(ssh unlock --for): expected a duration such as 15m or 8h, or session | received: \"never\""
        );
        let error = refusal(control.call(&ssh_unlock("wrok", None)));
        assert_eq!(error.code, ErrorCode::UnknownKey);

        let audit = audit_lines(&sandbox);
        assert!(
            audit.iter().any(|line| line
                .contains(r#""action":"unlock","outcome":"refused","reason":"gui-only""#)),
            "received: {audit:?}"
        );
    }

    #[test]
    fn ssh_unlock_of_a_vault_key_points_to_the_vault() {
        let sandbox = Sandbox::new("control-ssh-unlock-vault", &vault_config());
        let _daemon = start_headless_with_vault(&sandbox, account_with_a_key());
        let error = refusal(sandbox.control().call(&ssh_unlock("deploy", None)));
        assert_eq!(error.code, ErrorCode::NotAllowed);
        assert!(error.message.ends_with("run `chaveiro vault unlock`"), "received: {error}");
    }

    #[test]
    fn a_vault_unlocks_and_logs_in_through_the_terminal_with_no_display() {
        let sandbox = Sandbox::new("control-vault-terminal", &vault_config());
        let _daemon = start_headless_with_vault(&sandbox, account_with_a_key());
        let mut control = sandbox.control();

        // Without a terminal the answer is as before.
        let error = refusal(control.call(&Request::VaultUnlock));
        assert!(error.message.ends_with("the client offered no terminal"), "received: {error}");

        let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
        let vault = vault_of(user.call(&mut control, &Request::VaultUnlock));
        assert_eq!(vault.state, VaultState::Unlocked);
        assert_eq!(user.rejections(), [None, Some("Wrong master password. Try again.")]);
        assert_eq!(
            (user.asked[0].ask, user.asked[0].action),
            (TerminalSecret::MasterPassword, TerminalAction::Unlock)
        );

        // A refusal in the terminal is a denial, and says where it happened.
        assert_eq!(vault_of(control.call(&Request::VaultLock)).state, VaultState::Locked);
        let error = refusal(TypingUser::typing(&[]).call(&mut control, &Request::VaultUnlock));
        assert_eq!(
            error.message,
            "(vault unlock): expected the master password in the terminal | received: it was refused"
        );

        let sandbox = Sandbox::new("control-login-terminal", &vault_config());
        let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Authenticator);
        let _daemon = start_headless_with_vault(&sandbox, account);
        let mut user = TypingUser::typing(&[MASTER_PASSWORD, LOGIN_CODE]);
        let vault = vault_of(user.call(&mut sandbox.control(), &login_as("ana@example.com")));
        assert_eq!(vault.state, VaultState::Unlocked);
        let asked: Vec<_> =
            user.asked.iter().map(|ask| (ask.ask, ask.action, ask.code_source.clone())).collect();
        assert_eq!(
            asked,
            [
                (TerminalSecret::MasterPassword, TerminalAction::Login, None),
                (
                    TerminalSecret::Code,
                    TerminalAction::Login,
                    Some(TerminalCodeSource::Authenticator)
                ),
            ]
        );

        // With an API key, the terminal is asked for the master password only, for the
        // account the key belongs to.
        let sandbox = Sandbox::new("control-login-api-key-terminal", &vault_config());
        let account = FakeVaultAccount::logged_out().asking_for(CodeRequest::Authenticator);
        let _daemon = start_headless_with_vault(&sandbox, account);
        let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
        let vault = vault_of(user.call(&mut sandbox.control(), &the_fake_key()));
        assert_eq!(vault.login_method, Some(VaultLoginMethod::ApiKey));
        let asked: Vec<_> = user
            .asked
            .iter()
            .map(|ask| (ask.ask, ask.subject.clone(), ask.rejected.clone()))
            .collect();
        let subject = TerminalSubject::Vault {
            account: "ana@example.com".into(),
            server: "vault.example.com".into(),
        };
        assert_eq!(
            asked,
            [
                (TerminalSecret::MasterPassword, subject.clone(), None),
                (
                    TerminalSecret::MasterPassword,
                    subject,
                    Some("Wrong master password. Try again.".into())
                ),
            ]
        );
    }

    #[test]
    fn a_field_the_cli_gate_confirms_takes_the_master_password_in_a_terminal() {
        // cli_gate = "confirm" is the default.
        let sandbox = Sandbox::new("control-get-terminal", &vault_config());
        let _daemon = start_headless_with_vault(&sandbox, account_with_items().already_unlocked());
        let mut user = TypingUser::typing(&[MASTER_PASSWORD]);

        let value = field_of(user.call(&mut sandbox.control(), &get("item-2", "Recovery")));

        assert_eq!(value.value.expose(), "4729-1180");
        assert_eq!(user.asked.len(), 1);
        assert_eq!(
            (user.asked[0].ask, user.asked[0].action, &user.asked[0].subject),
            (
                TerminalSecret::MasterPassword,
                TerminalAction::Reveal,
                // The field as the dialog labels it.
                &TerminalSubject::VaultField {
                    item: "GitHub".into(),
                    field: "field \u{201c}Recovery\u{201d}".into()
                }
            )
        );
        let audit = audit_lines(&sandbox);
        assert!(
            audit.last().is_some_and(|line| line.contains(r#""approval":"master-password""#)),
            "received: {audit:?}"
        );
    }

    #[test]
    fn a_write_the_cli_gate_confirms_takes_the_master_password_in_a_terminal() {
        // cli_gate = "confirm" is the default: a dialog would ask one click, and a
        // terminal, which cannot show one, asks for the master password instead.
        let sandbox = Sandbox::new("control-write-terminal", &vault_config());
        let _daemon = start_headless_with_vault(&sandbox, account_with_items().already_unlocked());
        let mut user = TypingUser::typing(&["wrong", MASTER_PASSWORD]);
        let edit = Request::VaultEditLogin {
            item: "item-4".into(),
            changes: chaveiro_proto::VaultLoginChanges {
                password: Some(SecretText::new("correct horse".into())),
                ..chaveiro_proto::VaultLoginChanges::default()
            },
        };

        let written = user.call(&mut sandbox.control(), &edit).unwrap();

        assert!(
            matches!(&written, Response::VaultWritten(written) if written.item == "Mail"),
            "(edit in a terminal): expected vault-written | received: {written:?}"
        );
        let asked: Vec<_> =
            user.asked.iter().map(|ask| (ask.ask, ask.action, ask.subject.clone())).collect();
        let mail = TerminalSubject::VaultItem { item: "Mail".into() };
        assert_eq!(
            asked,
            [
                (TerminalSecret::MasterPassword, TerminalAction::Save, mail.clone()),
                (TerminalSecret::MasterPassword, TerminalAction::Save, mail),
            ]
        );
        assert_eq!(user.rejections(), [None, Some("Wrong master password. Try again.")]);
        let audit = audit_lines(&sandbox);
        assert!(
            audit.last().is_some_and(|line| line.contains(r#""action":"write""#)
                && line.contains(r#""approval":"master-password""#)),
            "(audit): expected a write approved by the master password | received: {audit:?}"
        );
    }

    #[test]
    fn reload_applies_a_new_configuration_and_refuses_a_broken_one() {
        let sandbox = Sandbox::new("control-reload", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        assert_eq!(sandbox.sign_a_file()[0], 14);

        // A second name for the same file, a key that does not load, and new settings. The
        // longer burst loosens, so the scripted dialog approves it.
        sandbox.write_config(&format!(
            "{}\n[keys.gone]\npath = \"~/no-such-file\"\n",
            config_with_key("work").replace("[agent]", "[agent]\nburst = \"45s\"")
        ));
        let Response::Reloaded { keys, problems } = control.call(&Request::Reload).unwrap() else {
            panic!("expected a reload");
        };
        assert_eq!(keys, 1);
        assert_eq!(problems.len(), 1, "received: {problems:?}");
        assert_eq!(problems[0].subject, "gone");
        assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
        // The key that is in both configurations stayed unlocked.
        assert_eq!(daemon.agent().statuses().len(), 1);
        assert!(matches!(daemon.agent().statuses()[0].state, KeyState::Unlocked { .. }));

        // A broken file changes nothing and says what is wrong with it.
        sandbox.write_config("[keys.work]\npath = \"~/id_ed25519\"\ngate = \"sometimes\"\n");
        let error = refusal(control.call(&Request::Reload));
        assert_eq!(error.code, ErrorCode::InvalidConfiguration);
        assert!(error.message.contains("keys.work.gate"), "received: {error}");
        assert!(error.message.ends_with("keeps the configuration it had."), "received: {error}");
        assert_eq!(daemon.agent().settings().burst.as_secs(), 45);
        assert_eq!(daemon.agent().statuses().len(), 1);
    }

    #[test]
    fn reload_reports_a_prompter_change_that_needs_a_restart() {
        let sandbox = Sandbox::new("control-prompter", &config_with_key("work"));
        // A prompter nobody approved is asked about first, in the dialog that is running.
        let _daemon = Daemon::start_with(&sandbox.options, scripted("approve")).unwrap();
        sandbox.write_config("[agent]\nprompter = \"~/another-prompter\"\n");
        let Response::Reloaded { keys, problems } =
            sandbox.control().call(&Request::Reload).unwrap()
        else {
            panic!("expected a reload");
        };
        assert_eq!(keys, 0);
        assert_eq!(problems.len(), 1, "received: {problems:?}");
        assert_eq!(problems[0].subject, "agent.prompter");
        assert_eq!(problems[0].kind, Some(ProblemKind::Agent));
        assert!(problems[0].message.contains("until it is restarted"), "{}", problems[0].message);
    }

    #[test]
    fn audit_tail_returns_the_newest_records_oldest_first() {
        let sandbox = Sandbox::new("control-audit", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        for _ in 0..3 {
            assert_eq!(sandbox.sign_a_file()[0], 14);
        }
        let Response::AuditTail { records } =
            control.call(&Request::AuditTail { limit: 2 }).unwrap()
        else {
            panic!("expected audit records");
        };
        assert_eq!(records.len(), 2);
        assert!(records[0].time <= records[1].time);
        // The first of the three, the one approved with the passphrase, is not among them.
        for record in &records {
            assert_eq!(record.event.approval.as_deref(), Some("none"));
            assert_eq!(record.event.subject.as_deref(), Some("work"));
        }
    }

    #[test]
    fn audit_verify_reports_the_line_after_an_edited_one() {
        let sandbox = Sandbox::new("control-audit-verify", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut control = sandbox.control();
        for _ in 0..3 {
            assert_eq!(sandbox.sign_a_file()[0], 14);
        }
        let Response::AuditChain { breaks } = control.call(&Request::AuditVerify).unwrap() else {
            panic!("expected the state of the chain");
        };
        assert_eq!(breaks, [], "(chain of an untouched log)");

        // Someone with the user's access rewrites the subject of the first record.
        let audit_path = sandbox.options.paths.audit_log();
        let text = fs::read_to_string(&audit_path).unwrap();
        assert!(
            text.lines().count() >= 3,
            "(records written): expected at least 3 | received: {text}"
        );
        fs::write(&audit_path, text.replacen("\"work\"", "\"play\"", 1)).unwrap();

        let Response::AuditChain { breaks } = control.call(&Request::AuditVerify).unwrap() else {
            panic!("expected the state of the chain");
        };
        assert_eq!(breaks.len(), 1, "received: {breaks:?}");
        assert_eq!(
            (breaks[0].file.as_str(), breaks[0].line, breaks[0].problem),
            ("audit.jsonl", Some(2), chaveiro_proto::AuditChainProblem::Mismatch)
        );
    }

    fn vault_config() -> String {
        format!("{}{VAULT_SECTION}", config_with_key("work"))
    }

    fn account_with_a_key() -> FakeVaultAccount {
        let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        FakeVaultAccount::locked().with_key("item-1", "deploy", free)
    }

    fn vault_of(response: Result<Response, CallError>) -> VaultStatus {
        match response {
            Ok(Response::Vault(vault)) => vault,
            other => panic!("expected the vault | received: {other:?}"),
        }
    }

    #[test]
    fn a_vault_that_is_only_read_says_so_and_refuses_the_rest_unasked() {
        let config = format!("{}{KEEPASS_VAULT_SECTION}", config_with_key("work"));
        let sandbox = Sandbox::new("control-vault-read-only", &config);
        // One answer in the script, for the unlock at the end: a refusal that asked the
        // user first would use it up.
        let script = format!("secret:{MASTER_PASSWORD}");
        let account = ReadOnlyFakeAccount::new(account_with_a_key());
        let _daemon = start_with_vault(&sandbox, &script, account);
        let mut control = sandbox.control();

        let status = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(status.server, "~/work.kdbx");
        assert_eq!(status.kind, chaveiro_proto::VaultKind::Keepass);
        assert_eq!(
            status.supports,
            chaveiro_proto::VaultSupport {
                login: false,
                sync: false,
                write: false,
                quick_unlock: false
            }
        );
        assert_eq!((status.synced_seconds_ago, status.login_method), (None, None));

        let secret = |text: &str| SecretText::new(text.to_owned());
        let refused = [
            (
                Request::VaultLogin { email: None, accept_kdf_change: false },
                "unsupported-by-vault",
                "(vault ~/work.kdbx): expected a vault with an account on a server to log in | \
                 received: a KeePass database file",
            ),
            (
                Request::VaultLoginApiKey {
                    client_id: secret(FAKE_API_CLIENT_ID),
                    client_secret: secret(FAKE_API_CLIENT_SECRET),
                    accept_kdf_change: false,
                },
                "unsupported-by-vault",
                "(vault ~/work.kdbx): expected a vault with an account on a server to log in | \
                 received: a KeePass database file",
            ),
            (
                Request::VaultLogout,
                "unsupported-by-vault",
                "(vault ~/work.kdbx): expected a vault with an account on a server to log out | \
                 received: a KeePass database file",
            ),
            (
                Request::VaultSync,
                "unsupported-by-vault",
                "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync | \
                 received: a KeePass database file",
            ),
            (
                Request::VaultQuickUnlockEnable,
                "unsupported-by-vault",
                "(vault ~/work.kdbx): expected a vault that seals its key under a system \
                 credential to turn quick unlock on | received: a KeePass database file",
            ),
            (
                Request::VaultTrash { item: "deploy".into() },
                "read-only-vault",
                "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | \
                 received: a KeePass database file",
            ),
        ];
        for (request, reason, message) in refused {
            let error = refusal(control.call(&request));
            assert_eq!(
                (error.code, error.reason.as_deref(), error.message.as_str()),
                (ErrorCode::NotAllowed, Some(reason), message),
                "{}",
                request.name()
            );
        }

        // What every vault does still works, and the script's one answer is still there.
        let unlocked = vault_of(control.call(&Request::VaultUnlock));
        assert_eq!(unlocked.state, VaultState::Unlocked);
    }

    #[test]
    fn a_weak_kdf_reaches_the_client_once_the_vault_unlocks_and_stays_after_a_lock() {
        let sandbox = Sandbox::new("control-vault-weak-kdf", &vault_config());
        let script = format!("secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, account_with_a_key().with_weak_kdf(5000));
        let mut control = sandbox.control();
        let weak = [chaveiro_proto::VaultWarning::KdfBelowRecommended { iterations: 5000 }];

        assert_eq!(vault_of(control.call(&Request::VaultStatus)).warnings, []);
        assert_eq!(vault_of(control.call(&Request::VaultUnlock)).warnings, weak);
        assert_eq!(vault_of(control.call(&Request::VaultLock)).warnings, weak);
    }

    #[test]
    fn the_vault_unlocks_through_the_dialog_and_locks_on_request() {
        let sandbox = Sandbox::new("control-vault", &vault_config());
        let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, account_with_a_key());
        let mut control = sandbox.control();
        let vault_key_gate = |control: &mut chaveiro_proto::Client<Stream>| {
            let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
                panic!("expected the keys");
            };
            let key = keys.into_iter().find(|key| key.name == "deploy").unwrap();
            (key.state, key.policy.gate)
        };

        let locked = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(
            locked,
            VaultStatus {
                server: "https://vault.example.com".into(),
                kind: chaveiro_proto::VaultKind::Bitwarden,
                supports: chaveiro_proto::VaultSupport::default(),
                state: VaultState::Locked,
                account: Some("ana@example.com".into()),
                login_required: false,
                reason: None,
                ssh_keys: 1,
                synced_seconds_ago: Some(0),
                sync_problem: None,
                // The configuration names no email and leaves the rest to the defaults.
                configured_email: None,
                cli_gate: Some("confirm".into()),
                clipboard_clear_seconds: Some(30),
                login_method: Some(VaultLoginMethod::Password),
                warnings: Vec::new(),
                keyring_problem: None,
                trash_deletes_for_good: false,
            }
        );
        assert_eq!(vault_key_gate(&mut control), (SshKeyState::Locked, "confirm".to_owned()));
        // The vault, not a passphrase of its own, is what unlocks a vault key.
        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        let deploy = keys.iter().find(|key| key.name == "deploy").map(|key| key.passphrase);
        assert_eq!(deploy, Some(Some(false)), "(vault key deploy): expected no passphrase");

        // A wrong password first: the dialog asks again and the second one opens it.
        let unlocked = vault_of(control.call(&Request::VaultUnlock));
        assert_eq!(unlocked, VaultStatus { state: VaultState::Unlocked, ..locked.clone() });
        // The answer comes after the keys took the policies the vault revealed.
        assert_eq!(
            vault_key_gate(&mut control),
            (SshKeyState::Unlocked { remaining_seconds: None }, "none".to_owned())
        );
        let Response::Status(status) = control.call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        assert_eq!(status.vault, Some(unlocked.clone()));
        assert_eq!((status.keys, status.unlocked_keys), (2, 1));

        // Unlocking what is unlocked asks nobody: the script has no answer left to give.
        assert_eq!(vault_of(control.call(&Request::VaultUnlock)), unlocked);

        assert_eq!(vault_of(control.call(&Request::VaultLock)), locked);
        assert_eq!(vault_key_gate(&mut control), (SshKeyState::Locked, "confirm".to_owned()));
        // Locking what is locked is not an event.
        assert_eq!(vault_of(control.call(&Request::VaultLock)), locked);

        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 2, "received: {audit:?}");
        assert!(
            audit[0].contains(r#""action":"unlock","outcome":"allowed""#)
                && audit[0].contains(r#""subject":"ana@example.com""#)
                && audit[0].contains(r#""approval":"master-password""#)
                && audit[0].contains(r#""process":{"pid":"#),
            "received: {}",
            audit[0]
        );
        assert!(
            audit[1].contains(r#""action":"lock","outcome":"allowed","reason":"user""#),
            "received: {}",
            audit[1]
        );
    }

    #[test]
    fn a_vault_unlock_that_the_user_does_not_finish_leaves_it_locked_and_says_why() {
        let cases = [
            ("deny", "the dialog was denied", "denied", "user-denied"),
            (
                "secret:a,secret:b,secret:c",
                "a wrong one too many times",
                "denied",
                "too-many-attempts",
            ),
        ];
        for (index, (script, received, outcome, reason)) in cases.into_iter().enumerate() {
            let sandbox = Sandbox::new(&format!("control-vault-no-{index}"), &vault_config());
            let _daemon = start_with_vault(&sandbox, script, account_with_a_key());
            let mut control = sandbox.control();

            let error = refusal(control.call(&Request::VaultUnlock));

            assert_eq!(error.code, ErrorCode::NotApproved);
            assert_eq!(
                error.message,
                format!(
                    "(vault unlock): expected the master password in the dialog | received: {received}"
                )
            );
            assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
            let audit = audit_lines(&sandbox);
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(
                audit[0].contains(&format!(
                    r#""action":"unlock","outcome":"{outcome}","reason":"{reason}""#
                )),
                "received: {}",
                audit[0]
            );
        }
    }

    #[test]
    fn locking_the_ssh_keys_locks_the_vault_that_holds_some_of_them() {
        let sandbox = Sandbox::new("control-vault-ssh-lock", &vault_config());
        let script = format!("secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, account_with_a_key());
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        // The key from a file is locked already; only the vault's is counted.
        let locked = control.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
        assert_eq!(locked, Response::SshLocked { locked: 0 });
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);

        let locked = control.call(&Request::SshLock { key: Some("deploy".into()) }).unwrap();
        assert_eq!(locked, Response::SshLocked { locked: 1 });
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
    }

    #[test]
    fn vault_requests_say_when_there_is_no_vault_or_no_account() {
        let sandbox = Sandbox::new("control-no-vault", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
        let mut control = sandbox.control();
        for request in [Request::VaultStatus, Request::VaultUnlock, Request::VaultLock] {
            let error = refusal(control.call(&request));
            assert_eq!(error.code, ErrorCode::NoVault, "received for {request:?}: {error}");
            assert!(
                error.message.starts_with("(vault): expected a [vault] section"),
                "received: {error}"
            );
            // What to do about it: name the setting, the file, and that a restart is needed.
            let file = sandbox.options.config_file.display();
            assert!(
                error
                    .message
                    .contains(&format!("add `server = \"<url>\"` under [vault] in {file} and"))
                    && error.message.contains("restart the agent"),
                "(missing [vault]): expected the fix and the restart | received: {error}"
            );
        }
        let Response::Status(status) = control.call(&Request::Status).unwrap() else {
            panic!("expected a status");
        };
        assert_eq!(status.vault, None);

        let sandbox = Sandbox::new("control-vault-logged-out", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let mut control = sandbox.control();
        let status = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(
            (status.state, status.account, status.ssh_keys),
            (VaultState::LoggedOut, None, 0)
        );
        let error = refusal(control.call(&Request::VaultUnlock));
        assert_eq!(error.code, ErrorCode::VaultLoggedOut);
        assert_eq!(
            error.message,
            "(vault https://vault.example.com): expected a logged-in account to unlock | received: logged out"
        );
    }

    fn served_names(control: &mut chaveiro_proto::Client<Stream>) -> Vec<String> {
        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        keys.into_iter().map(|key| key.name).collect()
    }

    #[test]
    fn a_sync_on_request_serves_what_the_server_holds_now() {
        let sandbox = Sandbox::new("control-vault-sync", &vault_config());
        let account = account_with_a_key();
        let server = account.server();
        let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
        let mut control = sandbox.control();

        let locked = refusal(control.call(&Request::VaultSync));
        assert_eq!(locked.code, ErrorCode::VaultLocked);
        assert_eq!(
            locked.message,
            "(vault https://vault.example.com): expected an unlocked vault to sync | received: \
             locked; `chaveiro vault unlock` first"
        );
        assert_eq!(server.syncs_started(), 0, "(locked vault): expected no sync started");

        vault_of(control.call(&Request::VaultUnlock));
        assert_eq!(served_names(&mut control), ["work", "deploy"]);
        let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        server.hold_only_the_rsa_key("item-2", "backup", free);

        // The answer already counts the keys the sync brought.
        let synced = vault_of(control.call(&Request::VaultSync));
        assert_eq!((synced.state, synced.ssh_keys), (VaultState::Unlocked, 1));
        assert_eq!(synced.sync_problem, None);
        assert_eq!(served_names(&mut control), ["work", "backup"]);
    }

    #[test]
    fn a_sync_that_fails_says_why_and_the_status_keeps_saying_it() {
        let sandbox = Sandbox::new("control-vault-sync-fails", &vault_config());
        let account = account_with_a_key();
        let server = account.server();
        server.fail_syncs_with(Some(SyncError::Unavailable(
            "(server): expected an answer | received: none".into(),
        )));
        let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let offline = refusal(control.call(&Request::VaultSync));
        assert_eq!(offline.code, ErrorCode::Failed);
        assert_eq!(
            offline.message,
            "(vault sync): expected the vault from https://vault.example.com | received: \
             (server): expected an answer | received: none"
        );
        let status = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(
            status.sync_problem.as_deref(),
            Some("(server): expected an answer | received: none")
        );
        // What the device holds is still served.
        assert_eq!(served_names(&mut control), ["work", "deploy"]);

        server.fail_syncs_with(Some(SyncError::LoginRequired(
            "the server refused to renew the session".into(),
        )));
        let ended = refusal(control.call(&Request::VaultSync));
        assert_eq!(
            ended.message,
            "(vault sync): expected a session the server accepts | received: the server \
             refused to renew the session; `chaveiro vault login` starts a new one"
        );
        assert!(vault_of(control.call(&Request::VaultStatus)).login_required);

        let sandbox = Sandbox::new("control-vault-sync-logged-out", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let logged_out = refusal(sandbox.control().call(&Request::VaultSync));
        assert_eq!(logged_out.code, ErrorCode::VaultLoggedOut);
        assert_eq!(
            logged_out.message,
            "(vault https://vault.example.com): expected a logged-in account to sync | received: logged out"
        );
    }

    /// The agent fell back to files because the keyring was locked, so the session the
    /// account holds is out of reach: the status and the sync say the keyring, not the
    /// server, until a login.
    #[test]
    fn a_login_wanted_for_a_locked_keyring_is_reported_as_such() {
        const PROBLEM: &str = "(secret service collection \"Login\"): expected it unlocked | \
                               received: locked, and the provider would unlock it only with a \
                               prompt";
        let sandbox = Sandbox::new("control-vault-keyring-problem", &vault_config());
        let account = FakeVaultAccount::locked().with_login_required();
        let server = account.server();
        server.fail_syncs_with(Some(SyncError::LoginRequired("no stored session".into())));
        let script = format!("secret:{MASTER_PASSWORD},secret:{MASTER_PASSWORD}");
        let daemon = start_with_vault(&sandbox, &script, account);
        daemon.state().default_vault().unwrap().service.note_keyring_problem(Some(PROBLEM.into()));
        let mut control = sandbox.control();

        let status = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(
            (status.login_required, status.keyring_problem.as_deref()),
            (true, Some(PROBLEM)),
            "(status of an account that needs a login with the keyring passed over)"
        );
        vault_of(control.call(&Request::VaultUnlock));
        let sync = refusal(control.call(&Request::VaultSync)).message;
        assert!(
            sync.contains("unlock the keyring and restart the agent") && sync.contains(PROBLEM),
            "(vault sync): expected the keyring named, not the server | received: {sync}"
        );

        // The server takes the new session from here on. Left failing, a sync the
        // daemon starts after the login would mark the login as wanted again before
        // the status is read (#155).
        server.fail_syncs_with(None);
        control.call(&login_as("ana@example.com")).unwrap();
        let status = vault_of(control.call(&Request::VaultStatus));
        assert_eq!(
            (status.login_required, status.keyring_problem),
            (false, None),
            "(status after a login): expected the keyring problem gone"
        );
    }

    fn login_as(email: &str) -> Request {
        Request::VaultLogin { email: Some(email.into()), accept_kdf_change: false }
    }

    #[test]
    fn a_login_downloads_the_vault_and_leaves_it_unlocked() {
        let sandbox = Sandbox::new("control-login", &vault_config());
        let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
        let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        let account = FakeVaultAccount::logged_out().with_key("item-1", "deploy", free);
        let _daemon = start_with_vault(&sandbox, &script, account);
        let mut control = sandbox.control();
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).ssh_keys, 0);

        let vault = vault_of(control.call(&login_as(" ana@example.com ")));

        assert_eq!(
            (vault.state, vault.account.as_deref(), vault.ssh_keys),
            (VaultState::Unlocked, Some("ana@example.com"), 1)
        );
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(r#""action":"login","outcome":"allowed""#)
                && audit[0].contains(r#""subject":"ana@example.com""#)
                && audit[0].contains(r#""approval":"master-password""#),
            "received: {}",
            audit[0]
        );

        // The session is good: a second login asks nothing, and the script has no
        // answer left that would be accepted.
        assert_eq!(vault_of(control.call(&login_as("ana@example.com"))), vault);
        assert_eq!(audit_lines(&sandbox).len(), 1);
    }

    #[test]
    fn a_login_asks_for_the_code_the_server_wants() {
        let cases = [
            (CodeRequest::Authenticator, 0),
            (CodeRequest::Email { address: Some("a***@example.com".into()) }, 1),
            (CodeRequest::NewDevice, 0),
            (CodeRequest::YubiKey, 0),
        ];
        for (index, (request, emails)) in cases.into_iter().enumerate() {
            let sandbox = Sandbox::new(&format!("control-login-code-{index}"), &vault_config());
            // A refused code first, then the right one as people type it: in two groups.
            let script = format!(
                "secret:{MASTER_PASSWORD};code=secret:000000,secret:{} {}",
                &LOGIN_CODE[..3],
                &LOGIN_CODE[3..]
            );
            let account = FakeVaultAccount::logged_out().asking_for(request.clone());
            let emails_sent = account.emails_sent();
            let _daemon = start_with_vault(&sandbox, &script, account);

            let vault = vault_of(sandbox.control().call(&login_as("ana@example.com")));

            assert_eq!(vault.state, VaultState::Unlocked, "received for {request:?}");
            assert_eq!(emails_sent.load(Ordering::Relaxed), emails, "received for {request:?}");
            let audit = audit_lines(&sandbox);
            assert!(
                audit[0].contains(r#""approval":"master-password+code""#),
                "received: {}",
                audit[0]
            );
        }
    }

    fn security_key_request(relying_party: &str) -> CodeRequest {
        let details = serde_json::json!({
            "rpId": relying_party,
            "challenge": "Y2hhbGxlbmdl",
            "allowCredentials": [{"type": "public-key", "id": "a2V5"}],
        });
        let server = ServerUrl::parse("https://vault.example.com").unwrap();
        let challenge = SecurityKeyChallenge::from_details(&details, &server).unwrap();
        CodeRequest::SecurityKey(Box::new(challenge))
    }

    fn start_with_security_key(
        sandbox: &Sandbox,
        script: &str,
        relying_party: &str,
        device: &Arc<ScriptedAuthenticator>,
    ) -> Daemon {
        let account =
            FakeVaultAccount::logged_out().asking_for(security_key_request(relying_party));
        let replacements = Replacements {
            approver: scripted(script),
            vault_account: Some(Box::new(account)),
            authenticator: Some(Arc::clone(device) as Arc<dyn Authenticator>),
            ..Replacements::default()
        };
        Daemon::start_replacing(&sandbox.options, replacements).unwrap()
    }

    #[test]
    fn a_login_with_a_security_key_has_it_sign_the_servers_challenge() {
        let sandbox = Sandbox::new("control-login-security-key", &vault_config());
        let device = Arc::new(ScriptedAuthenticator::ed25519());
        let script = format!("secret:{MASTER_PASSWORD};confirm=approve");
        let _daemon = start_with_security_key(&sandbox, &script, "vault.example.com", &device);

        let vault = vault_of(sandbox.control().call(&login_as("ana@example.com")));

        assert_eq!(vault.state, VaultState::Unlocked);
        let seen = device.seen();
        assert_eq!(seen.len(), 1, "(assertions): received: {seen:?}");
        assert_eq!(seen[0].application, "vault.example.com");
        assert!(seen[0].user_presence && !seen[0].user_verification, "received: {seen:?}");
        let audit = audit_lines(&sandbox);
        assert!(
            audit[0].contains(r#""approval":"master-password+security-key""#),
            "received: {}",
            audit[0]
        );
    }

    #[test]
    fn a_security_key_that_does_not_sign_or_another_relying_party_fails_the_login() {
        let cases = [
            (
                "vault.example.com",
                Some(Scripted::Fails(AuthenticatorError::NoDevice)),
                "confirm=approve",
                "received: none plugged in",
                1,
            ),
            ("evil.example", None, "confirm=approve", "its own host, vault.example.com", 0),
            ("vault.example.com", None, "confirm=deny", "the dialog was denied", 0),
        ];
        for (index, (relying_party, scripted_answer, confirm, expected, assertions)) in
            cases.into_iter().enumerate()
        {
            let sandbox =
                Sandbox::new(&format!("control-login-security-key-{index}"), &vault_config());
            let device = Arc::new(ScriptedAuthenticator::ed25519());
            if let Some(answer) = scripted_answer {
                device.next(answer);
            }
            let script = format!("secret:{MASTER_PASSWORD};{confirm}");
            let _daemon = start_with_security_key(&sandbox, &script, relying_party, &device);

            let failed = refusal(sandbox.control().call(&login_as("ana@example.com")));

            assert!(failed.message.contains(expected), "received: {failed}");
            assert_eq!(device.seen().len(), assertions, "({expected})");
        }
    }

    #[test]
    fn a_login_that_does_not_go_through_says_which_step_stopped_it() {
        let wrong_code = "secret:open sesame;code=secret:1,secret:2,secret:3";
        let cases = [
            (
                "secret:a,secret:b,secret:c",
                None,
                "(vault login): expected the master password in the dialog | received: a wrong one too many times",
                r#""action":"login","outcome":"denied","reason":"too-many-attempts""#,
            ),
            (
                "deny",
                None,
                "(vault login): expected the master password in the dialog | received: the dialog was denied",
                r#""outcome":"denied","reason":"user-denied""#,
            ),
            (
                wrong_code,
                Some(CodeRequest::Authenticator),
                "(vault login): expected the code in the dialog | received: a wrong one too many times",
                r#""outcome":"denied","reason":"too-many-attempts""#,
            ),
            (
                "secret:open sesame;code=deny",
                Some(CodeRequest::NewDevice),
                "(vault login): expected the code in the dialog | received: the dialog was denied",
                r#""outcome":"denied","reason":"user-denied""#,
            ),
        ];
        for (index, (script, second_step, message, record)) in cases.into_iter().enumerate() {
            let sandbox = Sandbox::new(&format!("control-login-no-{index}"), &vault_config());
            let mut account = FakeVaultAccount::logged_out();
            if let Some(request) = second_step {
                account = account.asking_for(request);
            }
            let _daemon = start_with_vault(&sandbox, script, account);
            let mut control = sandbox.control();

            let error = refusal(control.call(&login_as("ana@example.com")));

            assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
            assert_eq!(error.message, message);
            assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
            let audit = audit_lines(&sandbox);
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(audit[0].contains(record), "received: {}", audit[0]);
        }
    }

    #[test]
    fn a_login_refused_for_single_sign_on_says_so_and_names_it_to_the_client() {
        let sandbox = Sandbox::new("control-login-sso-required", &vault_config());
        let account = FakeVaultAccount::logged_out().requiring_sso();
        let script = format!("secret:{MASTER_PASSWORD},deny");
        let _daemon = start_with_vault(&sandbox, &script, account);
        let mut control = sandbox.control();

        let error = refusal(control.call(&login_as("ana@example.com")));

        assert_eq!(
            error.message,
            "(vault login): expected the master password in the dialog | received: (server): \
             expected success | received: HTTP 400: Sso authentication is required."
        );
        assert_eq!(error.reason.as_deref(), Some("sso-required acme"));
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
    }

    #[test]
    fn a_login_refuses_changed_key_derivation_until_told_to_accept_it() {
        let sandbox = Sandbox::new("control-login-kdf", &vault_config());
        let script = format!("secret:{MASTER_PASSWORD}");
        let account = FakeVaultAccount::logged_out().with_changed_kdf();
        let _daemon = start_with_vault(&sandbox, &script, account);
        let mut control = sandbox.control();

        let error = refusal(control.call(&login_as("ana@example.com")));
        assert_eq!(error.code, ErrorCode::KdfChanged);
        assert_eq!(
            error.message,
            "(vault login): expected the master password in the dialog | received: (server KDF): expected the cached settings or stronger | received: weaker ones"
        );
        let audit = audit_lines(&sandbox);
        assert!(
            audit[0].contains(r#""outcome":"failed","reason":"unavailable""#),
            "received: {}",
            audit[0]
        );

        let accepting =
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true };
        assert_eq!(vault_of(control.call(&accepting)).state, VaultState::Unlocked);
    }

    fn login_with_key(client_id: &str, client_secret: &str) -> Request {
        Request::VaultLoginApiKey {
            client_id: SecretText::new(client_id.into()),
            client_secret: SecretText::new(client_secret.into()),
            accept_kdf_change: false,
        }
    }

    fn the_fake_key() -> Request {
        login_with_key(FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET)
    }

    #[test]
    fn an_api_key_login_asks_only_the_master_password_and_says_how_it_logged_in() {
        let sandbox = Sandbox::new("control-login-api-key", &vault_config());
        let script = format!("secret:wrong,secret:{MASTER_PASSWORD}");
        let free = KeyPolicy { gate: Gate::None, ..KeyPolicy::vault_default() };
        // An account whose second step could not be answered: the key skips it.
        let account = FakeVaultAccount::logged_out()
            .asking_for(CodeRequest::Authenticator)
            .with_key("item-1", "deploy", free);
        let _daemon = start_with_vault(&sandbox, &script, account);
        let mut control = sandbox.control();

        let vault = vault_of(control.call(&the_fake_key()));

        assert_eq!(
            (vault.state, vault.account.as_deref(), vault.ssh_keys, vault.login_method),
            (VaultState::Unlocked, Some("ana@example.com"), 1, Some(VaultLoginMethod::ApiKey))
        );
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(r#""action":"login","outcome":"allowed""#)
                && audit[0].contains(r#""subject":"ana@example.com""#)
                && audit[0].contains(r#""approval":"api-key+master-password""#),
            "received: {}",
            audit[0]
        );
        for secret in [FAKE_API_CLIENT_ID, FAKE_API_CLIENT_SECRET] {
            assert!(
                !audit[0].contains(secret),
                "(audit): expected no key | received: {}",
                audit[0]
            );
        }

        // The session is good: a second login asks nothing, and the key is not checked.
        assert_eq!(vault_of(control.call(&login_with_key(FAKE_API_CLIENT_ID, "other"))), vault);
    }

    #[test]
    fn an_api_key_the_server_refuses_fails_before_the_master_password_is_asked() {
        let sandbox = Sandbox::new("control-login-api-key-refused", &vault_config());
        // A script that would log in if it were asked: it must not be.
        let script = format!("secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
        let mut control = sandbox.control();

        let error = refusal(control.call(&login_with_key(FAKE_API_CLIENT_ID, "notTheSecret")));

        assert_eq!(
            (error.code, error.reason.as_deref()),
            (ErrorCode::Failed, Some("api-key-refused"))
        );
        assert_eq!(
            error.message,
            "(vault login): expected an API key the server accepts | received: a refusal; check \
             client_id and client_secret, or get the key again from the web vault"
        );
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::LoggedOut);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(r#""action":"login","outcome":"failed","reason":"api-key-refused""#)
                && !audit[0].contains("subject")
                && !audit[0].contains("notTheSecret"),
            "received: {}",
            audit[0]
        );
    }

    #[test]
    fn an_api_key_of_the_wrong_shape_or_another_account_is_refused_without_asking() {
        let sandbox = Sandbox::new("control-login-api-key-shape", &vault_config());
        let script = format!("secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
        let error = refusal(sandbox.control().call(&login_with_key("organization.1", "s")));
        assert_eq!(error.code, ErrorCode::Malformed);
        assert!(
            error.message.starts_with(
                "(client_id): expected user.<uuid>, the personal API key of the account | \
                 received: \"organization.…\""
            ),
            "received: {error}"
        );
        assert!(audit_lines(&sandbox).is_empty(), "nothing was attempted");

        let sandbox = Sandbox::new("control-login-api-key-other", &vault_config());
        // The device holds ana, whose session ended: a login is due, for ana only.
        let held =
            FakeVaultAccount::locked().with_login_required().with_api_key_of("bob@example.com");
        let _daemon = start_with_vault(&sandbox, &script, held);
        let error = refusal(sandbox.control().call(&the_fake_key()));
        assert_eq!(
            (error.code, error.message.as_str()),
            (
                ErrorCode::Failed,
                "(vault login): expected ana@example.com, the account on this device | received: \
                 bob@example.com; log out first to change accounts"
            )
        );
    }

    #[test]
    fn a_login_takes_the_account_from_the_request_the_configuration_or_the_device() {
        // Nobody names one.
        let sandbox = Sandbox::new("control-login-nobody", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let anonymous = Request::VaultLogin { email: None, accept_kdf_change: false };
        let error = refusal(sandbox.control().call(&anonymous));
        assert_eq!(error.code, ErrorCode::Malformed);
        assert_eq!(
            error.message,
            "(vault login): expected the account's email, in the request or as `email` in [vault] | received: neither"
        );
        assert!(audit_lines(&sandbox).is_empty(), "nothing was attempted");

        // The configuration does.
        let config = format!("{}email = \"ana@example.com\"\n", vault_config());
        let sandbox = Sandbox::new("control-login-config", &config);
        let script = format!("secret:{MASTER_PASSWORD}");
        let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::logged_out());
        assert_eq!(vault_of(sandbox.control().call(&anonymous)).state, VaultState::Unlocked);

        // The device holds another account: a login would replace it.
        let sandbox = Sandbox::new("control-login-other", &vault_config());
        let _daemon = start_with_vault(&sandbox, &script, FakeVaultAccount::locked());
        let error = refusal(sandbox.control().call(&login_as("bob@example.com")));
        assert_eq!(error.code, ErrorCode::Failed);
        assert_eq!(
            error.message,
            "(vault login): expected ana@example.com, the account on this device | received: bob@example.com; log out first to change accounts"
        );
    }

    #[test]
    fn the_vault_status_tells_a_client_the_settings_it_follows() {
        let config = format!(
            "{}email = \"ana@example.com\"\ncli_gate = \"master\"\nclipboard_clear = \"45s\"\n",
            vault_config()
        );
        let sandbox = Sandbox::new("control-vault-settings", &config);
        let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let vault = vault_of(sandbox.control().call(&Request::VaultStatus));
        assert_eq!(
            (vault.configured_email.as_deref(), vault.cli_gate.as_deref()),
            (Some("ana@example.com"), Some("master")),
            "received: {vault:?}"
        );
        assert_eq!(vault.clipboard_clear_seconds, Some(45), "received: {vault:?}");
    }

    #[test]
    fn the_scripted_prompter_denies_a_kind_of_question_its_script_does_not_cover() {
        // Lists for a passphrase and a code only: the master password dialog of the
        // unlock has none, and no general list to fall back on.
        let sandbox = Sandbox::new("control-script-kinds", &vault_config());
        let script = "passphrase=secret:x;code=secret:y";
        let _daemon = start_with_vault(&sandbox, script, account_with_a_key());
        let error = refusal(sandbox.control().call(&Request::VaultUnlock));
        assert!(error.message.ends_with("the dialog was denied"), "received: {error}");
    }

    /// Regression: one `status` built the vault's key list several times for every one of
    /// its keys.
    #[test]
    fn a_status_builds_the_key_list_of_a_vault_once() {
        let sandbox = Sandbox::new("control-status-once", &vault_config());
        let account = account_with_a_key();
        let server = account.server();
        let _daemon = start_with_vault(&sandbox, "deny", account);
        let mut control = sandbox.control();
        // Locked, so nothing but the requests reads the list.
        for request in [Request::Status, Request::VaultStatus, Request::Status] {
            let before = server.key_lists();
            control.call(&request).unwrap();
            assert_eq!(server.key_lists() - before, 1, "({request:?}): expected one key list");
        }
    }

    /// Regression: a start loaded the keys once to judge them against the baseline and
    /// again to serve them.
    #[test]
    fn a_start_loads_the_keys_once_when_the_baseline_tightens_nothing() {
        let sandbox = Sandbox::new("control-start-once", &vault_config());
        let account = account_with_a_key();
        let server = account.server();
        let daemon = start_with_vault(&sandbox, "deny", account);
        let at_start = server.key_lists();

        daemon.state().rebuild_keys();

        assert_eq!(server.key_lists(), 2 * at_start, "(key lists): expected a start to cost one");
        assert_eq!(daemon.agent().statuses().len(), 2, "(keys served): the file's and the vault's");
    }

    #[test]
    fn an_answer_is_what_the_request_brought_or_its_error() {
        let found = answer(Ok(true), |already| Response::WindowOpened { already });
        assert_eq!(found, Response::WindowOpened { already: true });

        let error = ControlError::new(ErrorCode::Failed, "(x): expected y | received: z");
        let refused = answer(Err(error.clone()), |()| Response::WindowReplaced);
        assert_eq!(refused, Response::Error(error));
    }

    #[test]
    fn a_logout_takes_the_account_and_its_keys_off_the_device() {
        let sandbox = Sandbox::new("control-logout", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", account_with_a_key());
        let mut control = sandbox.control();
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).ssh_keys, 1);

        let vault = vault_of(control.call(&Request::VaultLogout));

        assert_eq!((vault.state, vault.account, vault.ssh_keys), (VaultState::LoggedOut, None, 0));
        let Response::SshKeys { keys } = control.call(&Request::SshKeys).unwrap() else {
            panic!("expected the keys");
        };
        let names: Vec<&str> = keys.iter().map(|key| key.name.as_str()).collect();
        assert_eq!(names, ["work"]);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(r#""action":"logout","outcome":"allowed","reason":"user""#)
                && audit[0].contains(r#""subject":"ana@example.com""#),
            "received: {}",
            audit[0]
        );
        // Nothing is left to log out of.
        assert_eq!(vault_of(control.call(&Request::VaultLogout)).state, VaultState::LoggedOut);
        assert_eq!(audit_lines(&sandbox).len(), 1);
    }

    /// The SSH key `deploy` (`item-1`), the login `GitHub` (`item-2`) with a password, a
    /// TOTP seed and a custom field, and a second login named `github` (`item-3`).
    fn account_with_items() -> FakeVaultAccount {
        let mut github = login_item("item-2", "GitHub");
        github.custom_fields =
            vec![FieldSummary { name: "Recovery".into(), kind: FieldKind::Hidden }];
        let mut work = login_item("item-3", "github");
        work.subtitle = Some("ana@work.example".into());
        account_with_a_key()
            .with_item_of(
                github,
                &[
                    (SecretField::Password, "hunter2"),
                    (SecretField::Totp, "JBSWY3DPEHPK3PXP"),
                    (SecretField::CustomField(0), "4729-1180"),
                ],
            )
            .with_item_of(work, &[(SecretField::Password, "work password")])
            .with_item_of(login_item("item-4", "Mail"), &[])
    }

    fn field_of(response: Result<Response, CallError>) -> VaultFieldValue {
        match response {
            Ok(Response::VaultField(value)) => value,
            other => panic!("expected a field | received: {other:?}"),
        }
    }

    fn get(item: &str, field: &str) -> Request {
        Request::VaultGet { item: item.into(), field: field.into(), prompt: true }
    }

    fn credential_for(protocol: &str, host: &str, username: Option<&str>) -> Request {
        Request::VaultCredential {
            query: VaultCredentialQuery {
                protocol: protocol.into(),
                host: host.into(),
                path: None,
                username: username.map(str::to_owned),
            },
        }
    }

    #[test]
    fn git_gets_the_one_login_of_an_address_after_the_approval_vault_get_asks_for() {
        let sandbox = Sandbox::new("control-credential", &vault_config());
        let mut bot = login_item("item-6", "Forge");
        bot.username = Some("bot".into());
        bot.uris = vec!["https://github.example.com".into()];
        let account = account_with_items().with_item_of(bot, &[(SecretField::Password, "token")]);
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let request = credential_for("https", "github.example.com", Some("bot"));
        let Ok(Response::VaultCredential(credential)) = control.call(&request) else {
            panic!("(vault credential): expected the credential of item-6");
        };
        assert_eq!(
            (credential.item_id.as_str(), credential.username.as_deref()),
            ("item-6", Some("bot"))
        );
        assert_eq!(credential.password.expose(), "token");
        let line = last_audit_line(&sandbox);
        assert!(
            line.contains(r#""action":"reveal""#)
                && line.contains(r#""approval":"confirm""#)
                && !line.contains(r#""token""#),
            "received: {line}"
        );

        // Three logins stand for the host: they are named, and none is picked.
        let several = refusal(control.call(&credential_for("https", "github.example.com", None)));
        assert_eq!(several.reason.as_deref(), Some("ambiguous-login"), "received: {several}");
        for id in ["item-2", "item-3", "item-6"] {
            assert!(several.message.contains(id), "({id}) received: {several}");
        }
        // Over http, by another host, or for a login without a password: none.
        for (protocol, host) in [
            ("http", "github.example.com"),
            ("https", "example.com"),
            ("https", "mail.example.com"),
        ] {
            let none = refusal(control.call(&credential_for(protocol, host, None)));
            assert_eq!(none.reason.as_deref(), Some(NO_LOGIN_REASON), "({host}): {none}");
        }
    }

    #[test]
    fn a_denied_git_credential_releases_nothing() {
        let sandbox = Sandbox::new("control-credential-denied", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let mail = credential_for("https", "github.example.com", Some("nobody"));
        let none = refusal(control.call(&mail));
        assert_eq!(none.reason.as_deref(), Some(NO_LOGIN_REASON), "received: {none}");
        let malformed = refusal(control.call(&credential_for("https", "a/b", None)));
        assert!(malformed.message.contains("a protocol and a host"), "received: {malformed}");
    }

    #[test]
    fn a_denial_of_the_one_matching_login_refuses_git() {
        let sandbox = Sandbox::new("control-credential-deny", &vault_config());
        let account = account_with_items()
            .with_item_of(login_item("item-6", "Forge"), &[(SecretField::Password, "token")]);
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let denied =
            refusal(control.call(&credential_for("https", "forge.example.com", Some("ana"))));
        assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
    }

    fn run_program(fields: &[(&str, &str)]) -> Request {
        Request::VaultRun {
            program: "/usr/bin/gh".into(),
            fields: fields
                .iter()
                .enumerate()
                .map(|(index, (item, field))| VaultRunField {
                    item: (*item).into(),
                    field: (*field).into(),
                    variable: format!("V{index}"),
                })
                .collect(),
        }
    }

    fn run_values(response: Result<Response, CallError>) -> Vec<String> {
        match response {
            Ok(Response::VaultRun { fields }) => {
                fields.iter().map(|field| field.value.expose().to_owned()).collect()
            }
            other => panic!("(vault run): expected values | received: {other:?}"),
        }
    }

    #[test]
    fn one_approval_gives_a_program_every_field_and_records_each() {
        let sandbox = Sandbox::new("control-run", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
        let mut control = sandbox.control();

        // Locked: the master password dialog is the one approval.
        let request = run_program(&[("item-2", "password"), ("item-2", "Recovery")]);
        assert_eq!(run_values(control.call(&request)), ["hunter2", "4729-1180"]);
        // Unlocked: one click.
        let request = run_program(&[("item-2", "password"), ("item-3", "password")]);
        assert_eq!(run_values(control.call(&request)), ["hunter2", "work password"]);

        let reveals: Vec<String> = audit_lines(&sandbox)
            .into_iter()
            .filter(|line| line.contains(r#""action":"reveal""#))
            .collect();
        assert_eq!(reveals.len(), 4, "(one record per field): received: {reveals:?}");
        for line in &reveals {
            assert!(
                line.contains(r#""program":"/usr/bin/gh""#)
                    && line.contains(r#""outcome":"allowed""#)
                    && !line.contains("hunter2")
                    && !line.contains("4729-1180"),
                "received: {line}"
            );
        }
        assert!(reveals[0].contains(r#""approval":"master-password""#), "received: {reveals:?}");
        assert!(reveals[3].contains(r#""approval":"confirm""#), "received: {reveals:?}");
    }

    #[test]
    fn a_run_releases_every_field_or_none() {
        let sandbox = Sandbox::new("control-run-refused", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
        let mut control = sandbox.control();

        let absent =
            refusal(control.call(&run_program(&[("item-2", "password"), ("item-4", "password")])));
        assert_eq!(absent.reason.as_deref(), Some("field-absent"), "received: {absent}");
        let cases = [
            (vec![("item-2", "password"), ("nothing", "password")], "unknown-item"),
            (vec![("item-2", "password"), ("item-2", "pin")], "unknown-field"),
            (vec![("item-1", "private-key")], "ssh-private-key"),
        ];
        for (fields, reason) in cases {
            let refused = refusal(control.call(&run_program(&fields)));
            assert_eq!(refused.reason.as_deref(), Some(reason), "received: {refused}");
        }
        let denied = refusal(control.call(&run_program(&[("item-2", "password")])));
        assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");

        let none = refusal(control.call(&run_program(&[])));
        assert!(none.message.contains("1 to 32 fields"), "received: {none}");
        assert!(
            audit_lines(&sandbox).iter().all(|line| !line.contains(r#""outcome":"allowed","#)
                || !line.contains(r#""action":"reveal""#)),
            "received: {:?}",
            audit_lines(&sandbox)
        );
    }

    #[test]
    fn a_run_with_a_protected_item_takes_the_master_password_for_all_of_it() {
        let sandbox = Sandbox::new(
            "control-run-reprompt",
            &format!("{}cli_gate = \"none\"\n", vault_config()),
        );
        let _daemon = start_with_vault(
            &sandbox,
            "master-password=deny;confirm=allow",
            account_with_a_protected_item(),
        );
        let mut control = sandbox.control();

        let denied = refusal(control.call(&run_program(&[("item-5", "password")])));
        assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
        // A field that is no secret asks nothing, protected or not.
        assert_eq!(run_values(control.call(&run_program(&[("item-5", "username")]))).len(), 1);
    }

    fn get_quietly(item: &str, field: &str) -> Request {
        Request::VaultGet { item: item.into(), field: field.into(), prompt: false }
    }

    #[test]
    fn an_approval_that_says_so_covers_the_same_field_until_the_vault_locks() {
        let sandbox = Sandbox::new("control-remember", &vault_config());
        let _daemon = start_with_vault(
            &sandbox,
            &script_confirming_with("approve+burst"),
            account_with_items(),
        );
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let refused = refusal(control.call(&get_quietly("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
        field_of(control.call(&get("item-2", "password")));
        // No dialog: a request that may not open one is answered.
        let again = field_of(control.call(&get_quietly("item-2", "password")));
        assert_eq!(again.value.expose(), "hunter2");
        let line = last_audit_line(&sandbox);
        assert!(line.contains(r#""approval":"burst""#), "received: {line}");

        // No other field of the item, and no other item.
        for (item, field) in [("item-2", "totp"), ("item-3", "password")] {
            let refused = refusal(control.call(&get_quietly(item, field)));
            assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({item} {field})");
        }

        vault_of(control.call(&Request::VaultLock));
        vault_of(control.call(&Request::VaultUnlock));
        let refused = refusal(control.call(&get_quietly("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(after a lock): {refused}");
    }

    /// Regression: an allowance to read a field again kept its time when a reload shortened
    /// `[agent] burst`.
    #[test]
    fn a_reload_with_a_shorter_burst_ends_an_allowance_sooner() {
        let with_burst =
            |burst| vault_config().replace("[agent]", &format!("[agent]\nburst = \"{burst}\""));
        let sandbox = Sandbox::new("control-remember-shorter", &with_burst("5m"));
        let _daemon = start_with_vault(
            &sandbox,
            &script_confirming_with("approve+burst"),
            account_with_items(),
        );
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));
        field_of(control.call(&get("item-2", "password")));
        field_of(control.call(&get_quietly("item-2", "password")));

        sandbox.write_config(&with_burst("1s"));
        control.call(&Request::Reload).unwrap();
        let reloaded = std::time::Instant::now();
        let error = loop {
            match control.call(&get_quietly("item-2", "password")) {
                Ok(_) => assert!(
                    reloaded.elapsed() < Duration::from_secs(30),
                    "(allowance): expected it to end 1 s after the reload | received: still in force"
                ),
                refused => break refusal(refused),
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(error.reason.as_deref(), Some("not-asked"), "received: {error}");
    }

    /// Regression: the dialog of `git-credential` offered to allow the throwaway shell Git
    /// runs it in, and remembered the field for it.
    #[test]
    fn an_approval_of_a_password_for_git_is_not_remembered() {
        let sandbox = Sandbox::new("control-remember-git", &vault_config());
        let mut bot = login_item("item-6", "Forge");
        bot.username = Some("bot".into());
        bot.uris = vec!["https://forge.example.com".into()];
        let account = account_with_items().with_item_of(bot, &[(SecretField::Password, "token")]);
        // A dialog that would choose the allowance, were it offered.
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let request = credential_for("https", "forge.example.com", Some("bot"));
        let answer = control.call(&request);
        assert!(matches!(answer, Ok(Response::VaultCredential(_))), "received: {answer:?}");

        let refused = refusal(control.call(&get_quietly("item-6", "password")));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
    }

    #[test]
    fn a_release_of_an_earlier_password_is_never_remembered_nor_covered_by_a_custom_field() {
        let sandbox = Sandbox::new("control-remember-history", &vault_config());
        let mut mail = login_item("item-7", "Forge");
        mail.custom_fields =
            vec![FieldSummary { name: "previous password 1".into(), kind: FieldKind::Hidden }];
        let account = account_with_items()
            .with_item_of(mail, &[(SecretField::CustomField(0), "custom")])
            .with_password_history("item-7", &["0ld-one"])
            .with_password_history("item-2", &["0ld-two"])
            .already_unlocked();
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
        let mut control = sandbox.control();
        let previous = |item: &str, prompt| Request::VaultHistoryPassword {
            item: item.into(),
            number: 1,
            prompt,
        };

        // Numbers move when the password changes: an entry is asked for each time.
        field_of(control.call(&previous("item-2", true)));
        let refused = refusal(control.call(&previous("item-2", false)));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(history): {refused}");

        field_of(control.call(&get("item-7", "previous password 1")));
        let refused = refusal(control.call(&previous("item-7", false)));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "(custom field): {refused}");
    }

    #[test]
    fn listing_a_history_or_being_refused_an_entry_does_not_count_as_use() {
        let sandbox = Sandbox::new("control-history-unused", &vault_config());
        let account =
            account_with_items().with_password_history("item-2", &["0ld-one"]).already_unlocked();
        let daemon = start_with_vault(&sandbox, &script_confirming_with("deny"), account);
        let mut control = sandbox.control();
        let used = || daemon.state().vaults()[0].service.last_used();
        let before = used();

        let listing = Request::VaultHistory { item: "item-2".into(), prompt: false };
        assert!(matches!(control.call(&listing), Ok(Response::VaultHistory(_))));
        assert_eq!(used(), before, "(listing): expected no use, as for a list of items");
        let release =
            Request::VaultHistoryPassword { item: "item-2".into(), number: 1, prompt: true };
        refusal(control.call(&release));
        assert_eq!(used(), before, "(denied): expected no use");
    }

    #[test]
    fn a_hidden_password_does_not_make_an_address_ambiguous() {
        let sandbox = Sandbox::new("control-credential-hidden", &vault_config());
        let login = |id: &str, host: &str, hidden: bool| {
            let mut item = login_item(id, id);
            item.uris = vec![format!("https://{host}")];
            item.password_hidden = hidden;
            item
        };
        let password = [(SecretField::Password, "5ecret")];
        let account = account_with_items()
            .with_item_of(login("item-6", "both.example", true), &password)
            .with_item_of(login("item-7", "both.example", false), &password)
            .with_item_of(login("item-8", "hidden.example", true), &password)
            .with_item_of(login("item-9", "hidden.example", true), &password)
            .already_unlocked();
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();

        let answer = control.call(&credential_for("https", "both.example", None));
        let Ok(Response::VaultCredential(credential)) = answer else {
            panic!("(one visible login): expected it | received: {answer:?}");
        };
        assert_eq!(credential.item_id, "item-7");

        let error = refusal(control.call(&credential_for("https", "hidden.example", None)));
        assert_eq!(error.reason.as_deref(), Some("password-hidden"), "received: {error}");
    }

    #[test]
    fn an_approval_of_a_file_or_a_previous_password_covers_that_release_only() {
        let sandbox = Sandbox::new("control-remember-file", &vault_config());
        let account = account_with_items()
            .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
            .with_attachment("item-5", "codes\n.txt", b"codes")
            .with_password_history("item-5", &["0ld-one"]);
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve+burst"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let file = |prompt| Request::VaultAttachmentGet {
            item: "item-5".into(),
            attachment: "codes\n.txt".into(),
            prompt,
        };
        let history =
            |prompt| Request::VaultHistoryPassword { item: "item-5".into(), number: 1, prompt };
        for (asked, quietly) in [(file(true), file(false)), (history(true), history(false))] {
            field_of(control.call(&asked));
            let refused = refusal(control.call(&quietly));
            assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({quietly:?}): {refused}");
        }
        // The dialog and the log get the name on one line.
        let audit = audit_lines(&sandbox).join("\n");
        assert!(audit.contains("codes.txt") && !audit.contains("codes\\n"), "received: {audit}");
    }

    #[test]
    fn a_plain_approval_and_a_protected_item_are_not_remembered() {
        for (name, answer, item) in
            [("plain", "approve", "item-2"), ("protected", "approve+burst", "item-5")]
        {
            let sandbox = Sandbox::new(&format!("control-remember-{name}"), &vault_config());
            let _daemon = start_with_vault(
                &sandbox,
                &script_confirming_with(answer),
                if item == "item-5" {
                    account_with_a_protected_item()
                } else {
                    account_with_items()
                },
            );
            let mut control = sandbox.control();
            field_of(control.call(&get(item, "password")));
            let refused = refusal(control.call(&get_quietly(item, "password")));
            assert_eq!(refused.reason.as_deref(), Some("not-asked"), "({name}): {refused}");
        }
    }

    /// The master password for the master password dialogs; the approval dialogs follow
    /// `confirm`.
    fn script_confirming_with(confirm: &str) -> String {
        format!("master-password=secret:{MASTER_PASSWORD};confirm={confirm}")
    }

    #[test]
    fn a_list_of_a_locked_vault_unlocks_it_and_shows_no_secret() {
        let sandbox = Sandbox::new("control-items", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
        let mut control = sandbox.control();

        let Response::VaultItems { items } =
            control.call(&Request::VaultItems { search: None, prompt: true }).unwrap()
        else {
            panic!("expected the items");
        };

        let rows: Vec<(&str, &str, VaultItemType)> = items
            .iter()
            .map(|item| (item.id.as_str(), item.name.as_str(), item.item_type))
            .collect();
        assert_eq!(
            rows,
            [
                ("item-1", "deploy", VaultItemType::SshKey),
                ("item-2", "GitHub", VaultItemType::Login),
                ("item-3", "github", VaultItemType::Login),
                ("item-4", "Mail", VaultItemType::Login),
            ]
        );
        let filled: Vec<Option<Vec<String>>> =
            items.iter().map(|item| item.filled_fields.clone()).collect();
        let names = |names: &[&str]| Some(names.iter().map(|name| (*name).to_owned()).collect());
        assert_eq!(
            filled,
            [
                names(&["public-key", "fingerprint"]),
                names(&["username", "uri", "password", "totp", "Recovery"]),
                names(&["username", "uri", "password"]),
                names(&["username", "uri"]),
            ],
            "(filled fields): expected what each item holds, by name"
        );
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
        let wire = serde_json::to_string(&items).unwrap();
        assert!(!wire.contains("hunter2"), "(list): expected no secret | received: {wire}");
        // The unlock is the only record: a list releases nothing.
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(audit[0].contains(r#""action":"unlock","outcome":"allowed""#), "{}", audit[0]);

        let search = Request::VaultItems { search: Some("WORK.example".into()), prompt: true };
        let Response::VaultItems { items } = control.call(&search).unwrap() else {
            panic!("expected the items");
        };
        let names: Vec<&str> = items.iter().map(|item| item.name.as_str()).collect();
        assert_eq!(names, ["github"]);
    }

    /// The items with words to find in notes and fields: a note and a text field of
    /// GitHub beside its hidden one, and a note of an item with the re-prompt.
    fn account_with_notes() -> FakeVaultAccount {
        let mut forge = login_item("item-5", "Forge");
        forge.custom_fields = vec![
            FieldSummary { name: "team".into(), kind: FieldKind::Text },
            FieldSummary { name: "seed".into(), kind: FieldKind::Hidden },
        ];
        let mut guarded = login_item("item-6", "Bank");
        guarded.reprompt = true;
        account_with_items()
            .with_item_of(
                forge,
                &[
                    (SecretField::Notes, "Spare token in the blue drawer"),
                    (SecretField::CustomField(0), "Platform"),
                    (SecretField::CustomField(1), "walrus"),
                ],
            )
            .with_item_of(guarded, &[(SecretField::Notes, "blue drawer too")])
    }

    fn content_search(search: &str) -> Request {
        Request::VaultSearch { search: search.into(), prompt: true }
    }

    fn names_found(response: Result<Response, CallError>) -> Vec<String> {
        match response {
            Ok(Response::VaultItems { items }) => items.into_iter().map(|item| item.name).collect(),
            other => panic!("(vault search): expected the items | received: {other:?}"),
        }
    }

    #[test]
    fn a_search_reads_notes_and_text_fields_after_one_approval_and_never_hidden_ones() {
        let sandbox = Sandbox::new("control-search", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_notes());
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        // Words from the name, the note and a text field, in any order.
        for search in ["drawer", "platform FORGE blue"] {
            assert_eq!(names_found(control.call(&content_search(search))), ["Forge"], "({search})");
        }
        // A hidden field, a password, and words one item does not hold together.
        for search in ["walrus", "hunter2", "4729", "drawer recovery"] {
            let found = names_found(control.call(&content_search(search)));
            assert!(found.is_empty(), "({search}): expected no item | received: {found:?}");
        }
        // The plain list reads no note.
        let listed = Request::VaultItems { search: Some("drawer".into()), prompt: true };
        assert!(names_found(control.call(&listed)).is_empty());
        let line = last_audit_line(&sandbox);
        assert!(
            line.contains(r#""action":"reveal""#)
                && line.contains("search notes and fields")
                && line.contains(r#""approval":"confirm""#)
                && !line.contains("drawer"),
            "received: {line}"
        );
    }

    #[test]
    fn a_value_that_does_not_decrypt_matches_nothing_and_stops_no_search() {
        let sandbox = Sandbox::new("control-search-damaged", &vault_config());
        let account = account_with_notes().with_item_of(
            login_item("item-0", "Anvil"),
            &[(SecretField::Notes, UNREADABLE_SECRET)],
        );
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        assert_eq!(names_found(control.call(&content_search("drawer"))), ["Forge"]);
        // The words the list shows of it still find it.
        assert_eq!(names_found(control.call(&content_search("anvil"))), ["Anvil"]);
    }

    #[test]
    fn a_search_of_notes_that_is_not_approved_finds_nothing() {
        let sandbox = Sandbox::new("control-search-denied", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_notes());
        let mut control = sandbox.control();
        vault_of(control.call(&Request::VaultUnlock));

        let denied = refusal(control.call(&content_search("drawer")));
        assert_eq!(denied.code, ErrorCode::NotApproved, "received: {denied}");
        let quiet = Request::VaultSearch { search: "drawer".into(), prompt: false };
        let refused = refusal(control.call(&quiet));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
        let empty = refusal(control.call(&content_search("  ")));
        assert!(empty.message.contains("expected words to search for"), "received: {empty}");
    }

    #[test]
    fn a_list_that_may_not_ask_leaves_a_locked_vault_locked_and_says_so() {
        let sandbox = Sandbox::new("control-items-no-prompt", &vault_config());
        // The dialog would unlock the vault, had it been opened.
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
        let mut control = sandbox.control();

        let error = refusal(control.call(&Request::VaultItems { search: None, prompt: false }));

        assert_eq!(error.code, ErrorCode::VaultLocked, "received: {error:?}");
        assert_eq!(
            error.message,
            "(vault https://vault.example.com): expected an unlocked vault to list its items \
             without asking | received: locked"
        );
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
        let audit = audit_lines(&sandbox);
        assert!(audit.is_empty(), "(no dialog): expected no record | received: {audit:?}");

        // Once unlocked, the same request lists.
        vault_of(control.call(&Request::VaultUnlock));
        let listed = control.call(&Request::VaultItems { search: None, prompt: false });
        assert!(
            matches!(&listed, Ok(Response::VaultItems { items }) if items.len() == 4),
            "(unlocked vault): expected the 4 items | received: {listed:?}"
        );
    }

    #[test]
    fn a_list_or_a_field_of_a_vault_that_is_not_there_says_why() {
        let sandbox = Sandbox::new("control-items-no-vault", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted("deny")).unwrap();
        let mut control = sandbox.control();
        for request in
            [Request::VaultItems { search: None, prompt: true }, get("GitHub", "password")]
        {
            assert_eq!(refusal(control.call(&request)).code, ErrorCode::NoVault);
        }

        let sandbox = Sandbox::new("control-items-logged-out", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let mut control = sandbox.control();
        let listed = refusal(control.call(&Request::VaultItems { search: None, prompt: true }));
        assert_eq!(listed.code, ErrorCode::VaultLoggedOut);
        assert_eq!(
            listed.message,
            "(vault https://vault.example.com): expected a logged-in account to list its items | received: logged out"
        );
        let read = refusal(control.call(&get("GitHub", "password")));
        assert_eq!(read.code, ErrorCode::VaultLoggedOut);
        let audit = audit_lines(&sandbox);
        assert!(
            audit[0].contains(r#""action":"reveal","outcome":"refused","reason":"logged-out""#),
            "received: {audit:?}"
        );

        let sandbox = Sandbox::new("control-items-locked-denied", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", account_with_items());
        let error =
            refusal(sandbox.control().call(&Request::VaultItems { search: None, prompt: true }));
        assert_eq!(error.code, ErrorCode::NotApproved);
    }

    /// Regression: `vault-get` built every item of the vault to read a field of one.
    #[test]
    fn a_field_is_read_without_listing_the_whole_vault() {
        let sandbox = Sandbox::new("control-get-one-item", &vault_config());
        let account = account_with_items();
        let server = account.server();
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();

        for asked in ["item-2", "Mail"] {
            field_of(control.call(&get(asked, "username")));
        }
        let shared = refusal(control.call(&get("GITHUB", "password")));
        assert!(shared.message.contains("2 of them"), "received: {shared}");

        assert_eq!(server.full_listings(), 0, "(full listings): expected none for a field");
        control.call(&Request::VaultItems { search: None, prompt: true }).unwrap();
        assert_eq!(server.full_listings(), 1, "(full listings): expected one for a list");
    }

    /// [`account_with_items`], unlocked, with a login that has the master password
    /// re-prompt.
    fn account_with_a_protected_item() -> FakeVaultAccount {
        let mut bank = login_item("item-5", "Bank");
        bank.reprompt = true;
        account_with_items()
            .with_item_of(
                bank,
                &[(SecretField::Password, "5ecret"), (SecretField::Totp, "JBSWY3DPEHPK3PXP")],
            )
            .already_unlocked()
    }

    #[test]
    fn a_password_the_organization_hides_is_released_by_no_request() {
        let sandbox = Sandbox::new("control-hidden-password", &vault_config());
        let mut shared = login_item("item-5", "Shared");
        shared.password_hidden = true;
        shared.uris = vec!["https://shared.example".into()];
        let account = account_with_items()
            .with_item_of(
                shared,
                &[(SecretField::Password, "5ecret"), (SecretField::Totp, "JBSWY3DPEHPK3PXP")],
            )
            .with_password_history("item-5", &["0ld-one"])
            .already_unlocked();
        // Anything asked would be approved: nothing may be asked.
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();

        let history =
            Request::VaultHistoryPassword { item: "item-5".into(), number: 1, prompt: true };
        let program = run_program(&[("item-5", "totp"), ("item-5", "password")]);
        let credential = Request::VaultCredential {
            query: VaultCredentialQuery {
                protocol: "https".into(),
                host: "shared.example".into(),
                path: None,
                username: None,
            },
        };
        for request in [get("item-5", "password"), history, program, credential] {
            let error = refusal(control.call(&request));
            assert_eq!(
                error.reason.as_deref(),
                Some("password-hidden"),
                "({}): received: {error}",
                request.name()
            );
        }
        let line = last_audit_line(&sandbox);
        assert!(line.contains(r#""reason":"password-hidden""#), "received: {line}");
        let listed = control.call(&Request::VaultItems { search: None, prompt: false });
        let Ok(Response::VaultItems { items }) = listed else {
            panic!("(vault-items): expected the items | received: {listed:?}");
        };
        let shared = items.iter().find(|item| item.id == "item-5").unwrap();
        assert!(shared.password_hidden, "(listing): expected it marked");
    }

    #[test]
    fn an_attachment_is_named_freely_and_released_behind_the_gate_of_a_password() {
        let sandbox = Sandbox::new("control-attachment", &vault_config());
        let account = account_with_items()
            .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
            .with_attachment("item-5", "codes.txt", b"\x00\xffcodes")
            .already_unlocked();
        let _daemon = start_with_vault(&sandbox, "confirm=deny", account);
        let mut control = sandbox.control();

        // The names are no secret.
        let Ok(Response::VaultField(listed)) = control.call(&get("item-5", "attachments")) else {
            panic!("(vault get attachments): expected the names");
        };
        assert_eq!(listed.value.expose(), "codes.txt (7 bytes)");

        let file = |name: &str, prompt| Request::VaultAttachmentGet {
            item: "item-5".into(),
            attachment: name.into(),
            prompt,
        };
        let error = refusal(control.call(&file("codes.txt", false)));
        assert_eq!(error.reason.as_deref(), Some("not-asked"), "received: {error}");
        let error = refusal(control.call(&file("codes.txt", true)));
        assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
        let error = refusal(control.call(&file("other.txt", true)));
        assert_eq!(error.reason.as_deref(), Some("unknown-attachment"), "received: {error}");
    }

    #[test]
    fn an_approved_attachment_arrives_in_base64_and_is_recorded_without_its_content() {
        let sandbox = Sandbox::new("control-attachment-approved", &vault_config());
        let account = account_with_items()
            .with_item_of(login_item("item-5", "Files"), &[(SecretField::Password, "5ecret")])
            .with_attachment("item-5", "codes.txt", b"\x00\xffcodes")
            .already_unlocked();
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();

        let request = Request::VaultAttachmentGet {
            item: "item-5".into(),
            attachment: "CODES.TXT".into(),
            prompt: true,
        };
        let Ok(Response::VaultField(file)) = control.call(&request) else {
            panic!("(vault attachment get): expected the file");
        };
        assert_eq!(file.value.expose(), "AP9jb2Rlcw==");
        let line = last_audit_line(&sandbox);
        assert!(
            line.contains("codes.txt") && !line.contains("AP9jb2Rlcw"),
            "(audit record): expected the name and not the content | received: {line}"
        );
    }

    #[test]
    fn a_server_items_password_history_is_listed_and_released_behind_the_gate() {
        let sandbox = Sandbox::new("control-server-history", &vault_config());
        let account = account_with_a_protected_item()
            .with_password_history("item-5", &["0ld-one", "0ld-two"]);
        // A click would be given; the protected item wants the password.
        let _daemon = start_with_vault(&sandbox, "master-password=deny;confirm=allow", account);
        let mut control = sandbox.control();

        let listing = Request::VaultHistory { item: "item-5".into(), prompt: false };
        let Ok(Response::VaultHistory(history)) = control.call(&listing) else {
            panic!("(vault-history of a server item): expected the entries");
        };
        let numbers: Vec<u32> = history.versions.iter().map(|version| version.number).collect();
        assert_eq!(numbers, [1, 2]);
        assert_eq!(history.versions[0].differs, [chaveiro_proto::VaultHistoryField::Password]);

        let release =
            |number| Request::VaultHistoryPassword { item: "item-5".into(), number, prompt: true };
        let error = refusal(control.call(&release(2)));
        assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
        let error = refusal(control.call(&release(3)));
        assert_eq!(error.reason.as_deref(), Some("unknown-version"), "received: {error}");
        assert!(error.message.contains("from 1 to 2"), "received: {error}");
        let line = last_audit_line(&sandbox);
        assert!(line.contains(r#""purpose":"previous password 3""#), "received: {line}");
    }

    #[test]
    fn an_approved_release_of_an_earlier_password_gives_that_entry() {
        let sandbox = Sandbox::new("control-server-history-release", &vault_config());
        let account =
            account_with_items().with_password_history("item-2", &["0ld-one"]).already_unlocked();
        let _daemon = start_with_vault(&sandbox, &script_confirming_with("approve"), account);
        let mut control = sandbox.control();

        let release =
            Request::VaultHistoryPassword { item: "item-2".into(), number: 1, prompt: true };
        let released = field_of(control.call(&release));

        assert_eq!(released.value.expose(), "0ld-one");
        assert_eq!(released.field, "previous password 1");
    }

    #[test]
    fn a_protected_item_asks_for_the_master_password_whatever_the_gate_says() {
        for gate in ["none", "confirm", "master"] {
            let sandbox = Sandbox::new(
                &format!("control-reprompt-{gate}"),
                &format!("{}cli_gate = \"{gate}\"\n", vault_config()),
            );
            // A click would be given; the password is not.
            let _daemon = start_with_vault(
                &sandbox,
                "master-password=deny;confirm=allow",
                account_with_a_protected_item(),
            );
            let mut control = sandbox.control();

            for field in ["password", "totp"] {
                let error = refusal(control.call(&get("item-5", field)));
                assert_eq!(
                    error.code,
                    ErrorCode::NotApproved,
                    "({gate}, {field}): expected the master password asked | received: {error}"
                );
            }
            let quiet = Request::VaultGet {
                item: "item-5".into(),
                field: "password".into(),
                prompt: false,
            };
            let error = refusal(control.call(&quiet));
            assert!(
                error.message.contains("master password re-prompt"),
                "({gate}, no dialog): expected the re-prompt named | received: {error}"
            );
            let username = field_of(control.call(&get("item-5", "username")));
            assert_eq!(username.value.expose(), "ana", "({gate}): a user name is no secret");
        }
    }

    #[test]
    fn a_protected_item_is_revealed_and_trashed_with_the_master_password() {
        let sandbox = Sandbox::new(
            "control-reprompt-given",
            &format!("{}cli_gate = \"none\"\n", vault_config()),
        );
        let _daemon = start_with_vault(
            &sandbox,
            &script_confirming_with("deny"),
            account_with_a_protected_item(),
        );
        let mut control = sandbox.control();

        let value = field_of(control.call(&get("item-5", "password")));
        assert_eq!(value.value.expose(), "5ecret");
        let audit = audit_lines(&sandbox);
        assert!(
            audit.iter().any(|line| line.contains(r#""approval":"master-password""#)),
            "(audit): expected the master password as the approval | received: {audit:?}"
        );
        // The write dialog would take a click for any other item, and the script denies it.
        let trashed = control.call(&Request::VaultTrash { item: "item-5".into() });
        assert!(
            matches!(trashed, Ok(Response::VaultWritten(_))),
            "(trash of a protected item): expected it done on the password | received: {trashed:?}"
        );
    }

    #[test]
    fn a_click_does_not_change_a_protected_item() {
        let sandbox = Sandbox::new("control-reprompt-write", &vault_config());
        let _daemon = start_with_vault(
            &sandbox,
            "master-password=deny;confirm=allow",
            account_with_a_protected_item(),
        );
        let mut control = sandbox.control();

        let error = refusal(control.call(&Request::VaultTrash { item: "item-5".into() }));

        assert_eq!(error.code, ErrorCode::NotApproved, "(trash): received: {error}");
    }

    #[test]
    fn the_window_click_does_not_release_a_protected_item() {
        let sandbox = Sandbox::new("control-reprompt-window", &vault_config());
        let daemon = start_with_vault(
            &sandbox,
            "master-password=deny;confirm=allow",
            account_with_a_protected_item(),
        );
        let requester = Requester::default();
        let caller = Caller { window: true, ..crate::test_support::client_caller(&requester) };

        let error = items::get(daemon.state(), &caller, "item-5", "password", true)
            .map(|value| value.field)
            .unwrap_err();

        assert_eq!(error.code, ErrorCode::NotApproved, "(window reveal): received: {error}");
    }

    #[test]
    fn a_field_of_a_locked_vault_takes_one_dialog_for_the_master_password() {
        let sandbox = Sandbox::new("control-get-locked", &vault_config());
        // The approval `cli_gate = "confirm"` asks for would be denied.
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("deny"), account_with_items());
        let mut control = sandbox.control();

        let value = field_of(control.call(&get("item-2", "password")));

        assert_eq!(
            (value.item.as_str(), value.item_id.as_str(), value.field.as_str()),
            ("GitHub", "item-2", "password")
        );
        assert_eq!(value.value.expose(), "hunter2");
        assert_eq!(value.seconds_remaining, None);
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(
                r#""action":"reveal","outcome":"allowed","subject":"GitHub","subject_id":"item-2","purpose":"password","origin":"local","approval":"master-password""#
            ) && audit[0].contains(r#""process":{"pid":"#),
            "received: {}",
            audit[0]
        );
        assert!(
            !audit[0].contains("hunter2"),
            "(audit): expected no secret | received: {}",
            audit[0]
        );
    }

    #[test]
    fn a_name_several_items_share_is_refused_after_the_unlock_with_each_of_them() {
        let sandbox = Sandbox::new("control-get-ambiguous", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
        let mut control = sandbox.control();

        let error = refusal(control.call(&get("GITHUB", "password")));

        assert_eq!(error.code, ErrorCode::Failed);
        assert_eq!(
            error.message,
            "(vault item \"GITHUB\"): expected one item | received: 2 of them; name one by its id:\n  \
             GitHub  ana  item-2\n  github  ana@work.example  item-3"
        );
        // The master password went into the vault, which stays open for the next try.
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Unlocked);
        let audit = audit_lines(&sandbox);
        assert!(
            audit[0].contains(
                r#""action":"reveal","outcome":"refused","reason":"ambiguous-item","subject":"GITHUB","purpose":"password""#
            ),
            "received: {audit:?}"
        );
        assert_eq!(
            field_of(control.call(&get("item-3", "password"))).value.expose(),
            "work password"
        );
    }

    #[test]
    fn a_secret_field_of_an_unlocked_vault_asks_what_the_cli_gate_says() {
        // (cli_gate, script, approval the record names). Each script denies the dialog
        // the gate should not open.
        let cases = [
            ("", "master-password=deny;confirm=approve".to_owned(), "confirm"),
            ("cli_gate = \"none\"\n", "deny".to_owned(), "none"),
            ("cli_gate = \"master\"\n", script_confirming_with("deny"), "master-password"),
        ];
        for (index, (gate, script, approval)) in cases.into_iter().enumerate() {
            let config = format!("{}{gate}", vault_config());
            let sandbox = Sandbox::new(&format!("control-get-gate-{index}"), &config);
            let account = account_with_items().already_unlocked();
            let _daemon = start_with_vault(&sandbox, &script, account);

            let value = field_of(sandbox.control().call(&get("item-2", "Recovery")));

            assert_eq!(value.value.expose(), "4729-1180", "received for gate {gate:?}");
            assert_eq!(value.field, "Recovery");
            let audit = audit_lines(&sandbox);
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(
                audit[0].contains(&format!(
                    r#""outcome":"allowed","subject":"GitHub","subject_id":"item-2","purpose":"Recovery","origin":"local","approval":"{approval}""#
                )),
                "received for gate {gate:?}: {}",
                audit[0]
            );
        }
    }

    #[test]
    fn a_secret_field_the_user_does_not_approve_stays_in_the_vault() {
        let cases = [
            ("", "deny", "an approval", "the dialog was denied", "user-denied"),
            (
                "cli_gate = \"master\"\n",
                "secret:a,secret:b,secret:c",
                "the master password",
                "a wrong one too many times",
                "too-many-attempts",
            ),
        ];
        for (index, (gate, script, wanted, received, reason)) in cases.into_iter().enumerate() {
            let config = format!("{}{gate}", vault_config());
            let sandbox = Sandbox::new(&format!("control-get-no-{index}"), &config);
            let account = account_with_items().already_unlocked();
            let _daemon = start_with_vault(&sandbox, script, account);

            let error = refusal(sandbox.control().call(&get("item-2", "password")));

            assert_eq!(error.code, ErrorCode::NotApproved);
            assert_eq!(
                error.message,
                format!("(vault get): expected {wanted} in the dialog | received: {received}")
            );
            assert_eq!(error.reason.as_deref(), Some(reason), "received: {error:?}");
            let audit = audit_lines(&sandbox);
            assert_eq!(audit.len(), 1, "received: {audit:?}");
            assert!(
                audit[0].contains(&format!(
                    r#""action":"reveal","outcome":"denied","reason":"{reason}","subject":"GitHub","subject_id":"item-2","purpose":"password""#
                )),
                "received: {}",
                audit[0]
            );
        }
    }

    #[test]
    fn a_field_read_without_asking_is_refused_where_a_dialog_would_open() {
        let quiet = |item: &str, field: &str| Request::VaultGet {
            item: item.into(),
            field: field.into(),
            prompt: false,
        };
        // Approves anything it is asked: nothing may be asked.
        let sandbox = Sandbox::new("control-get-quiet", &vault_config());
        let _daemon =
            start_with_vault(&sandbox, &script_confirming_with("approve"), account_with_items());
        let mut control = sandbox.control();

        let locked = refusal(control.call(&quiet("item-2", "totp")));
        assert_eq!(locked.code, ErrorCode::VaultLocked, "received: {locked:?}");
        assert_eq!(locked.reason.as_deref(), Some("not-asked"), "received: {locked:?}");
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);

        vault_of(control.call(&Request::VaultUnlock));
        let gated = refusal(control.call(&quiet("item-2", "totp")));
        assert_eq!(gated.code, ErrorCode::NotApproved, "received: {gated:?}");
        assert_eq!(gated.reason.as_deref(), Some("not-asked"), "received: {gated:?}");
        assert_eq!(
            gated.message,
            "(vault get): expected a field `cli_gate = \"confirm\"` releases without a dialog | \
             received: a request that may not open one"
        );
        // A field that is no secret is never gated.
        assert_eq!(field_of(control.call(&quiet("item-2", "username"))).value.expose(), "ana");

        let audit = audit_lines(&sandbox);
        let expected = [
            r#""action":"reveal","outcome":"refused","reason":"not-asked","subject":"item-2","purpose":"totp""#,
            r#""action":"unlock","outcome":"allowed""#,
            r#""action":"reveal","outcome":"refused","reason":"not-asked","subject":"GitHub","subject_id":"item-2","purpose":"totp""#,
            r#""action":"reveal","outcome":"allowed""#,
        ];
        assert_eq!(audit.len(), expected.len(), "received: {audit:?}");
        for (line, expected) in audit.iter().zip(expected) {
            assert!(line.contains(expected), "(audit): expected {expected} | received: {line}");
        }

        // A gate that asks nothing releases the code, as a refresh needs.
        let config = format!("{}cli_gate = \"none\"\n", vault_config());
        let sandbox = Sandbox::new("control-get-quiet-none", &config);
        let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
        let code = field_of(sandbox.control().call(&quiet("item-2", "totp")));
        assert_eq!(code.value.expose(), FAKE_TOTP_CODE);
    }

    #[test]
    fn a_field_that_is_no_secret_needs_no_approval() {
        let sandbox = Sandbox::new("control-get-plain", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
        let mut control = sandbox.control();

        assert_eq!(field_of(control.call(&get("item-2", "username"))).value.expose(), "ana");
        assert_eq!(
            field_of(control.call(&get("item-2", "URI"))).value.expose(),
            "https://github.example.com"
        );
        let public_key = field_of(control.call(&get("deploy", "public-key")));
        assert!(public_key.value.expose().starts_with("ssh-ed25519 AAAA"), "{public_key:?}");
        let fingerprint = field_of(control.call(&get("deploy", "fingerprint")));
        assert!(fingerprint.value.expose().starts_with("SHA256:"), "{fingerprint:?}");

        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 4, "received: {audit:?}");
        assert!(
            audit.iter().all(|line| line.contains(r#""outcome":"allowed""#)
                && line.contains(r#""approval":"none""#)),
            "received: {audit:?}"
        );
    }

    #[test]
    fn a_totp_field_gives_the_current_code_and_how_long_it_lasts() {
        let config = format!("{}cli_gate = \"none\"\n", vault_config());
        let sandbox = Sandbox::new("control-get-totp", &config);
        let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());

        let code = field_of(sandbox.control().call(&get("item-2", "totp")));

        assert_eq!(code.value.expose(), FAKE_TOTP_CODE);
        assert!(matches!(code.seconds_remaining, Some(1..=30)), "received: {code:?}");
    }

    #[test]
    fn a_private_key_is_never_read_and_its_refusal_opens_no_dialog() {
        let sandbox = Sandbox::new("control-get-private-key", &vault_config());
        // Approves anything it is asked: nothing may be asked.
        let _daemon = start_with_vault(&sandbox, "approve", account_with_items());
        let mut control = sandbox.control();

        let error = refusal(control.call(&get("deploy", "Private-Key")));

        assert_eq!(error.code, ErrorCode::Failed);
        assert_eq!(error.message, crate::vault::PRIVATE_KEY_REFUSAL);
        assert_eq!(vault_of(control.call(&Request::VaultStatus)).state, VaultState::Locked);
        let audit = audit_lines(&sandbox);
        assert_eq!(audit.len(), 1, "received: {audit:?}");
        assert!(
            audit[0].contains(
                r#""action":"reveal","outcome":"refused","reason":"ssh-private-key","subject":"deploy","purpose":"private-key""#
            ),
            "received: {}",
            audit[0]
        );
    }

    #[test]
    fn an_unknown_field_or_an_empty_one_is_refused_by_name_before_any_dialog() {
        // `cli_gate = "confirm"`, and a dialog that denies: a refusal that names the field
        // rather than the dialog shows that none opened.
        let sandbox = Sandbox::new("control-get-unknown", &vault_config());
        let _daemon = start_with_vault(&sandbox, "deny", account_with_items().already_unlocked());
        let mut control = sandbox.control();

        let unknown = refusal(control.call(&get("item-2", "pasword")));
        assert_eq!(
            unknown.message,
            "(vault item \"GitHub\"): expected a field of username | uri | password | totp | \
             notes | \"Recovery\" | received: \"pasword\""
        );
        assert_eq!(unknown.reason.as_deref(), Some("unknown-field"));
        let absent = refusal(control.call(&get("Mail", "password")));
        assert_eq!(
            absent.message,
            "(vault item \"Mail\"): expected a value in password | received: none stored"
        );
        assert_eq!(absent.reason.as_deref(), Some("field-absent"));
        let nobody = refusal(control.call(&get("Gmail", "password")));
        assert!(nobody.message.contains("received: \"Gmail\""), "received: {nobody}");

        let audit = audit_lines(&sandbox);
        let reasons: Vec<bool> = [
            r#""outcome":"refused","reason":"unknown-field""#,
            r#""outcome":"refused","reason":"field-absent""#,
            r#""outcome":"refused","reason":"unknown-item""#,
        ]
        .iter()
        .zip(&audit)
        .map(|(expected, line)| line.contains(expected))
        .collect();
        assert_eq!(reasons, [true, true, true], "received: {audit:?}");
    }

    #[test]
    fn stop_is_answered_before_the_daemon_ends() {
        let sandbox = Sandbox::new("control-stop", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        assert_eq!(sandbox.control().call(&Request::Stop).unwrap(), Response::Stopping);
        let reason = daemon.wait();
        assert!(matches!(reason, StopReason::Requested), "received: {reason}");
    }

    #[test]
    fn request_this_daemon_cannot_serve_is_refused_and_the_connection_goes_on() {
        let sandbox = Sandbox::new("control-refuse", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let mut stream = BufReader::new(Stream::connect(&sandbox.options.paths.control).unwrap());
        let mut exchange = |line: &str| {
            stream.get_mut().write_all(format!("{line}\n").as_bytes()).unwrap();
            let mut answer = String::new();
            stream.read_line(&mut answer).unwrap();
            answer
        };
        let newer = exchange(r#"{"version":2,"request":"status"}"#);
        assert!(newer.contains(r#""code":"unsupported-version""#), "received: {newer}");
        let unknown = exchange(r#"{"version":1,"request":"teleport"}"#);
        assert!(unknown.contains(r#""code":"unknown-request""#), "received: {unknown}");
        let served = exchange(r#"{"version":1,"request":"ssh-lock"}"#);
        assert_eq!(served, "{\"response\":\"ssh-locked\",\"locked\":0}\n");
    }

    /// The events of a watching connection, read on a thread of their own so that a test
    /// waits for them with a deadline.
    struct EventListener {
        events: std::sync::mpsc::Receiver<Event>,
    }

    impl EventListener {
        const PATIENCE: Duration = Duration::from_secs(5);

        fn start(mut watch: chaveiro_proto::Watch<Stream>) -> Self {
            let (heard, events) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                while let Ok(Some(event)) = watch.next_event() {
                    if heard.send(event).is_err() {
                        return;
                    }
                }
            });
            Self { events }
        }

        /// The events up to `wanted`, which is last.
        fn until(&self, wanted: &Event) -> Vec<Event> {
            let mut heard = Vec::new();
            while heard.last() != Some(wanted) {
                match self.events.recv_timeout(Self::PATIENCE) {
                    Ok(event) => heard.push(event),
                    Err(error) => panic!(
                        "(watch): expected {wanted:?} within {:?} | received: {heard:?}, then {error}",
                        Self::PATIENCE
                    ),
                }
            }
            heard
        }
    }

    #[test]
    fn a_watcher_hears_the_vault_the_keys_and_a_reload_change() {
        let sandbox = Sandbox::new("control-watch", &vault_config());
        let account = account_with_a_key();
        let server = account.server();
        let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
        let listener = EventListener::start(sandbox.control().watch().unwrap());
        let mut control = sandbox.control();

        vault_of(control.call(&Request::VaultUnlock));
        let unlocked = Event::Vault {
            change: chaveiro_proto::VaultChange::Unlocked,
            vault: Some("default".into()),
        };
        let heard = listener.until(&unlocked);
        // The keys follow the vault, and are told first.
        assert!(heard.contains(&Event::SshKeys), "(unlock): received: {heard:?}");

        server.fail_syncs_with(Some(SyncError::Unavailable("offline".into())));
        refusal(control.call(&Request::VaultSync));
        listener.until(&Event::Vault {
            change: chaveiro_proto::VaultChange::SyncFailed,
            vault: Some("default".into()),
        });

        vault_of(control.call(&Request::VaultLock));
        listener.until(&Event::Vault {
            change: chaveiro_proto::VaultChange::Locked,
            vault: Some("default".into()),
        });

        control.call(&Request::Reload).unwrap();
        let heard = listener.until(&Event::Reloaded);
        assert!(heard.contains(&Event::SshKeys), "(reload): received: {heard:?}");
    }

    #[test]
    fn a_watcher_is_told_the_audit_log_grew_once_the_record_can_be_read() {
        let sandbox = Sandbox::new("control-watch-audit", &vault_config());
        let account = account_with_a_key();
        let _daemon = start_with_vault(&sandbox, &format!("secret:{MASTER_PASSWORD}"), account);
        let listener = EventListener::start(sandbox.control().watch().unwrap());
        let mut control = sandbox.control();

        vault_of(control.call(&Request::VaultUnlock));
        listener.until(&Event::Audit);
        // The event follows the write: what it announces is already in the log.
        let Response::AuditTail { records } =
            control.call(&Request::AuditTail { limit: 10 }).unwrap()
        else {
            panic!("(audit-tail): expected the records");
        };
        let unlocks = records
            .iter()
            .filter(|record| {
                record.event.action == chaveiro_proto::AuditAction::Unlock
                    && record.event.outcome == chaveiro_proto::AuditOutcome::Allowed
            })
            .count();
        assert_eq!(unlocks, 1, "(unlocks in the log after the audit event): received: {records:?}");
    }

    #[test]
    fn watchers_are_capped_and_a_refused_one_keeps_its_connection() {
        let sandbox = Sandbox::new("control-watch-cap", &config_with_key("work"));
        let _daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let _watching: Vec<_> = (0..crate::events::MAX_SUBSCRIBERS)
            .map(|_| sandbox.control().watch().unwrap())
            .collect();
        let mut control = sandbox.control();
        let refused = refusal(control.call(&Request::Watch));
        assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"), "received: {refused}");
        assert!(matches!(control.call(&Request::SshKeys), Ok(Response::SshKeys { .. })));
    }

    /// A daemon whose window, once opened, is `launcher`'s; its dialogs follow `script`.
    fn start_with_window(sandbox: &Sandbox, script: &str, launcher: &FakeWindowLauncher) -> Daemon {
        let account = account_with_items().already_unlocked();
        start_with_vault_and_window(sandbox, script, account, Some(Box::new(launcher.clone())))
    }

    fn last_audit_line(sandbox: &Sandbox) -> String {
        audit_lines(sandbox).pop().unwrap_or_default()
    }

    #[test]
    fn a_refusal_pauses_a_client_and_never_the_window() {
        let process = ProcessIdentity { pid: 42, start_time: Some(7) };
        let requester = Requester {
            lineage: Some(chaveiro_core::burst::Lineage {
                system: chaveiro_core::burst::ProcessSystem::Host,
                process,
                process_group: None,
                session: chaveiro_core::burst::TerminalSession::NotOnThisSystem,
                ancestors: Vec::new(),
            }),
            ..Requester::default()
        };
        let caller = |window| Caller { window, ..crate::test_support::client_caller(&requester) };
        assert_eq!(caller(false).asker(), Some(process), "(client): expected its process");
        assert_eq!(caller(true).asker(), None, "(window): expected no process to pause");

        let question = caller(false).question(
            prompt::Ask::Pin,
            prompt::Subject::Program { program: "deploy".into() },
            prompt::Action::Unlock,
            Some("work".into()),
            None,
        );
        assert_eq!(
            question,
            Question {
                ask: prompt::Ask::Pin,
                subject: prompt::Subject::Program { program: "deploy".into() },
                action: prompt::Action::Unlock,
                origin: prompt::Origin::Local,
                process: None,
                asker: Some(process),
                code_source: None,
                quick_unlock: None,
                quick_unlock_notice: None,
                vault: Some("work".into()),
                unapproved_source: None,
                burst_seconds: None,
            },
            "(question of a client)"
        );
    }

    #[test]
    fn the_daemons_window_reads_a_confirmed_field_without_a_dialog() {
        // Every dialog is denied: a field that comes back came without one.
        let sandbox = Sandbox::new("control-window-reveal", &vault_config());
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();

        // Before the daemon started a window, this process is a client like any other.
        let before = refusal(control.call(&get("item-2", "password")));
        assert_eq!(before.reason.as_deref(), Some("user-denied"), "received: {before}");

        assert_eq!(
            control.call(&Request::OpenWindow).unwrap(),
            Response::WindowOpened { already: false }
        );
        assert_eq!(field_of(control.call(&get("item-2", "password"))).value.expose(), "hunter2");
        let line = last_audit_line(&sandbox);
        assert!(
            line.contains(r#""outcome":"allowed""#) && line.contains(r#""approval":"window""#),
            "received: {line}"
        );
        // A read nobody clicked for, such as the next TOTP code, needs no dialog either.
        let quiet =
            Request::VaultGet { item: "item-2".into(), field: "totp".into(), prompt: false };
        assert_eq!(field_of(control.call(&quiet)).value.expose(), FAKE_TOTP_CODE);

        // Once the window ended, its process is a client like any other again: one that
        // was refused this very read a moment ago, so it is refused without a dialog.
        launcher.end_window();
        let after = refusal(control.call(&get("item-2", "password")));
        assert_eq!(after.reason.as_deref(), Some("recently-denied"), "received: {after}");
    }

    #[test]
    fn the_window_table_decides_the_tray_and_the_start_with_the_daemon() {
        let config = format!("{}\n[window]\nstart_in_tray = true\n", vault_config());
        let sandbox = Sandbox::new("control-window-tray-start", &config);
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        assert_eq!(
            launcher.starts(),
            [WindowStart { tray: true, hidden: true }],
            "(start_in_tray): expected the window started hidden in the tray with the daemon"
        );
        let mut control = sandbox.control();
        assert_eq!(
            control.call(&Request::OpenWindow).unwrap(),
            Response::WindowOpened { already: true },
            "(chaveiro gui): expected the window in the tray raised, not a second one"
        );

        let sandbox = Sandbox::new(
            "control-window-no-tray",
            &format!("{}\n[window]\ntray = false\n", vault_config()),
        );
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        assert!(launcher.starts().is_empty(), "(default): expected no window before asked");
        sandbox.control().call(&Request::OpenWindow).unwrap();
        assert_eq!(launcher.starts(), [WindowStart { tray: false, hidden: false }]);
    }

    #[test]
    fn the_daemons_window_still_types_the_master_password_when_the_gate_wants_it() {
        let config = format!("{}cli_gate = \"master\"\n", vault_config());
        let sandbox = Sandbox::new("control-window-master", &config);
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        let refused = refusal(control.call(&get("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");

        // Told not to ask, it is refused: being the window never stands in for the
        // master password.
        let quiet =
            Request::VaultGet { item: "item-2".into(), field: "password".into(), prompt: false };
        let refused = refusal(control.call(&quiet));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
        let line = last_audit_line(&sandbox);
        assert!(
            line.contains(r#""outcome":"refused""#) && !line.contains(r#""approval":"window""#),
            "received: {line}"
        );
    }

    #[test]
    fn the_daemons_window_reads_nothing_from_a_locked_vault_without_the_master_password() {
        // The account stays locked, and every dialog is denied.
        let sandbox = Sandbox::new("control-window-locked", &vault_config());
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_vault_and_window(
            &sandbox,
            "deny",
            account_with_items(),
            Some(Box::new(launcher.clone())),
        );
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        assert!(sandbox.control().watch().unwrap().is_window(), "(this process is the window)");

        let quiet =
            Request::VaultGet { item: "item-2".into(), field: "password".into(), prompt: false };
        let refused = refusal(control.call(&quiet));
        assert_eq!(refused.reason.as_deref(), Some("not-asked"), "received: {refused}");
        let refused = refusal(control.call(&get("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
        assert!(
            audit_lines(&sandbox).iter().all(|line| !line.contains(r#""approval":"window""#)),
            "(audit log): expected no approval by the window | received: {:?}",
            audit_lines(&sandbox)
        );
    }

    #[test]
    fn a_client_that_is_not_the_started_window_gets_the_dialog() {
        let sandbox = Sandbox::new("control-window-other", &vault_config());
        // The window is some other process, by id and start time.
        let elsewhere = ProcessIdentity { pid: u32::MAX, start_time: Some(1) };
        let launcher = FakeWindowLauncher::as_process(elsewhere);
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        let refused = refusal(control.call(&get("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
        assert!(!sandbox.control().watch().unwrap().is_window());
    }

    #[test]
    fn a_second_open_raises_the_window_instead_of_starting_another() {
        let sandbox = Sandbox::new("control-window-raise", &vault_config());
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        let watch = sandbox.control().watch().unwrap();
        assert!(watch.is_window(), "(the window's subscription)");
        let listener = EventListener::start(watch);
        assert_eq!(
            control.call(&Request::OpenWindow).unwrap(),
            Response::WindowOpened { already: true }
        );
        listener.until(&Event::Raise);
        assert_eq!(launcher.launches(), 1);
    }

    #[test]
    fn the_window_is_replaced_at_its_own_request_and_then_reads_like_any_client() {
        let sandbox = Sandbox::new("control-window-replace", &vault_config());
        let launcher = FakeWindowLauncher::this_process();
        let daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        let mut old_watch = sandbox.control().watch().unwrap();
        assert!(old_watch.is_window(), "(old window's subscription before)");
        launcher.windows_come_up_on(Arc::clone(daemon.events()));
        launcher.next_as(ProcessIdentity { pid: u32::MAX, start_time: Some(1) });

        assert_eq!(control.call(&Request::ReplaceWindow).unwrap(), Response::WindowReplaced);

        assert_eq!(
            launcher.starts(),
            [WindowStart { tray: true, hidden: false }, WindowStart { tray: true, hidden: true }],
            "(replace-window): expected a second window, hidden in the tray"
        );
        // Its window subscription ends: a raise could no longer reach two windows.
        assert!(
            matches!(old_watch.next_event(), Ok(None) | Err(_)),
            "(old window's subscription): expected it closed"
        );
        // The old process is a client now: its read opens the dialog, which denies.
        let refused = refusal(control.call(&get("item-2", "password")));
        assert_eq!(refused.reason.as_deref(), Some("user-denied"), "received: {refused}");
        assert!(!sandbox.control().watch().unwrap().is_window(), "(old window's subscription)");
        // And it cannot have the new window replaced.
        let again = refusal(control.call(&Request::ReplaceWindow));
        assert_eq!(again.code, ErrorCode::NotAllowed, "received: {again}");
        assert_eq!(launcher.launches(), 2, "(refused replacement): expected no third window");
    }

    #[test]
    fn a_window_whose_replacement_dies_at_start_stays_the_window() {
        let sandbox = Sandbox::new("control-window-replace-dies", &vault_config());
        let launcher = FakeWindowLauncher::this_process();
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();
        launcher.next_as(ProcessIdentity { pid: u32::MAX, start_time: Some(1) });
        launcher.next_dies_at_start();

        let refused = refusal(control.call(&Request::ReplaceWindow));

        assert_eq!(refused.code, ErrorCode::Failed, "received: {refused}");
        // Still the window: its read needs no dialog, which would deny.
        assert!(
            matches!(control.call(&get("item-2", "password")), Ok(Response::VaultField(_))),
            "(old window after a failed replacement): expected it to read as the window"
        );
        assert!(sandbox.control().watch().unwrap().is_window(), "(old window's subscription)");
    }

    #[test]
    fn a_client_cannot_have_the_window_replaced() {
        let sandbox = Sandbox::new("control-window-replace-other", &vault_config());
        let elsewhere = ProcessIdentity { pid: u32::MAX, start_time: Some(1) };
        let launcher = FakeWindowLauncher::as_process(elsewhere);
        let _daemon = start_with_window(&sandbox, "deny", &launcher);
        let mut control = sandbox.control();
        control.call(&Request::OpenWindow).unwrap();

        let refused = refusal(control.call(&Request::ReplaceWindow));

        assert_eq!(
            refused.message,
            "(replace-window): expected a request from the agent's window | received: one from \
             another process"
        );
        assert_eq!(launcher.launches(), 1, "(refused): expected no second window");
    }

    /// A connection that has subscribed to events and is not read from again, the way a
    /// watcher that hung or was suspended looks to the daemon.
    fn subscribed_and_never_read(sandbox: &Sandbox) -> Stream {
        let mut stream = Stream::connect(&sandbox.options.paths.control).unwrap();
        stream.write_all(b"{\"version\":1,\"request\":\"watch\"}\n").unwrap();
        let mut answer = Vec::new();
        let mut byte = [0_u8; 1];
        while answer.last() != Some(&b'\n') {
            io::Read::read_exact(&mut stream, &mut byte).unwrap();
            answer.push(byte[0]);
        }
        let answer = String::from_utf8(answer).unwrap();
        assert!(
            answer.contains("watching"),
            "(watch): expected the subscription | received: {answer}"
        );
        stream
    }

    #[test]
    fn a_watcher_that_stops_reading_loses_its_connection_within_a_few_seconds() {
        let sandbox = Sandbox::new("control-watch-stuck", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let hub = daemon.events();

        // Publish more than the connection buffers hold, a few at a time so that the
        // forwarding thread keeps up until the buffer is full. The hub drops a subscriber
        // whose queue is full, and that should happen only once the thread is blocked in a
        // write. On a busy machine the thread can also fall behind before that, which
        // proves nothing: that attempt is thrown away and a new connection tried.
        let fill_until_dropped = || {
            let stuck = subscribed_and_never_read(&sandbox);
            let give_up = std::time::Instant::now() + Duration::from_secs(60);
            let mut published = 0_u32;
            while hub.held() > 0 {
                assert!(
                    std::time::Instant::now() < give_up,
                    "(buffer): expected it full after {published} events | received: still \
                     draining"
                );
                for _ in 0..4 {
                    hub.publish(&Event::SshKeys);
                    published += 1;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            (stuck, published)
        };
        let mut attempts = Vec::new();
        let (mut stuck, published) = loop {
            let (stuck, published) = fill_until_dropped();
            if published > 100 {
                break (stuck, published);
            }
            attempts.push(published);
            assert!(
                attempts.len() < 5,
                "(buffer): expected more than 100 events to fill it | received: {attempts:?} in \
                 five attempts, the subscriber was dropped before the connection was blocked"
            );
        };

        // The thread is blocked now. The daemon ends the connection by itself: writing to
        // it fails once the daemon has closed its end.
        let started = std::time::Instant::now();
        let patience = Duration::from_secs(10);
        while stuck.write_all(b"\n").is_ok() {
            assert!(
                started.elapsed() < patience,
                "(stuck watcher): expected its connection closed within {patience:?} | received: \
                 still open after {published} events"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn stopping_is_in_every_watchers_connection_by_the_time_the_daemon_has_stopped() {
        // The process ends when `wait` returns, so what is not written by then is lost.
        // Fifty rounds take about 1.5 s on an idle machine. A loaded one took over a minute
        // and nextest killed the test (#336), so the rounds stop once the budget is spent:
        // each one that runs is a whole check.
        let budget = Duration::from_secs(15);
        let started = std::time::Instant::now();
        for round in 0..50 {
            if round > 0 && started.elapsed() > budget {
                break;
            }
            let sandbox =
                Sandbox::new(&format!("control-stopping-{round}"), &config_with_key("work"));
            let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
            let mut watcher = subscribed_and_never_read(&sandbox);
            daemon.stopper().stop(StopReason::Requested);
            let _ = daemon.wait();
            assert!(
                watcher.input_waiting(),
                "(round {round}): expected the stopping event in the connection when the daemon \
                 returned | received: nothing yet"
            );
            let mut line = String::new();
            BufReader::new(&mut watcher).read_line(&mut line).unwrap();
            assert_eq!(line, "{\"event\":\"stopping\"}\n", "(round {round})");
        }
    }

    #[test]
    fn a_watcher_hears_the_daemon_stop() {
        let sandbox = Sandbox::new("control-watch-stop", &config_with_key("work"));
        let daemon = Daemon::start_with(&sandbox.options, scripted(PASSPHRASE_SCRIPT)).unwrap();
        let listener = EventListener::start(sandbox.control().watch().unwrap());
        daemon.stopper().stop(StopReason::Requested);
        let _ = daemon.wait();
        listener.until(&Event::Stopping);
    }
}
