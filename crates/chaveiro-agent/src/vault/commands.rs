// SPDX-License-Identifier: GPL-3.0-or-later

//! What the control channel asks of the vault: its status, an unlock, a lock, a sync, a
//! logout. A login is in [`super::login`].
//!
//! The master password is asked for in the daemon's own dialog and never travels over the
//! control channel: a client can start an unlock, only the user can finish it.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_core::seal::SealError;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultLoginMethod, VaultQuickUnlock, VaultStatus};
use chaveiro_ssh::agent::{Judgement, QUICK_UNLOCK_SPENT, Question, QuestionOutcome, Said};
use zeroize::Zeroizing;

use super::quick_unlock::{
    CheckAnswer, Forgetting, QuickUnlockSettings, VaultQuickUnlockOffer, check, enrolment_line_for,
    fallback_line_for, offer_quick_unlock, password_comes_first, startable_quick_unlock, unsigned,
};
use super::waiting::WaitingSecret;
use super::{
    Availability, LoginMethod, PendingQuickUnlock, PendingQuickUnlockEnrolment, ProviderContext,
    QuickUnlockFailure, QuickUnlockKeyProvider, QuickUnlockOutcome, QuickUnlockStatus, SyncError,
    VaultError, VaultState, tpm_pin,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault, ServedKeys};
use crate::tpm_keys::MIN_NEW_PIN_CHARS;
use crate::{diagnostics, unix_now};

/// The vault `caller` asks about: the one it names, or the default one.
pub(super) fn open_vault<'state>(
    state: &'state DaemonState,
    caller: &Caller<'_>,
) -> Result<&'state OpenVault, ControlError> {
    state.vault_for(caller.vault)
}

/// The vault as the control channel shows it.
pub(crate) fn status_of(daemon: &DaemonState, vault: &OpenVault) -> VaultStatus {
    status_among(daemon, vault, &daemon.served_keys())
}

/// [`status_of`], for an answer that has read the `served` keys already.
pub(crate) fn status_among(
    daemon: &DaemonState,
    vault: &OpenVault,
    served: &ServedKeys<'_>,
) -> VaultStatus {
    let ssh_keys = served.of_vault(vault).count();
    let (state, account, login_required, reason) = match vault.service.state() {
        VaultState::LoggedOut { reason } => {
            (chaveiro_proto::VaultState::LoggedOut, None, false, reason)
        }
        VaultState::Locked { email, login_required } => {
            (chaveiro_proto::VaultState::Locked, Some(email), login_required, None)
        }
        VaultState::Unlocked { email, login_required } => {
            (chaveiro_proto::VaultState::Unlocked, Some(email), login_required, None)
        }
    };
    let now = unix_now();
    let capabilities = vault.service.capabilities();
    VaultStatus {
        server: vault.source.clone(),
        kind: vault.kind,
        supports: chaveiro_proto::VaultSupport {
            login: capabilities.login,
            sync: capabilities.sync,
            write: capabilities.write,
            quick_unlock: capabilities.quick_unlock,
        },
        state,
        account,
        login_required,
        reason,
        ssh_keys: u32::try_from(ssh_keys).unwrap_or(u32::MAX),
        // Also for a source that follows its file by itself: a client tells from the age
        // getting smaller that what it shows was read again.
        synced_seconds_ago: vault.service.last_sync().map(|synced| now.saturating_sub(synced)),
        sync_problem: vault.service.sync_problem(),
        configured_email: daemon.vault_email(&vault.name),
        cli_gate: Some(daemon.vault_cli_gate(&vault.name).to_string()),
        clipboard_clear_seconds: Some(daemon.vault_clipboard_clear(&vault.name).as_secs()),
        login_method: vault.service.login_method().map(|method| match method {
            LoginMethod::Password => VaultLoginMethod::Password,
            LoginMethod::ApiKey => VaultLoginMethod::ApiKey,
        }),
        warnings: vault.service.warnings(),
        keyring_problem: vault.service.keyring_problem(),
        // The answer a trash asks for before its dialog (`Wanted::deletes_for_good`), so the
        // window words its button and its waiting line as the dialog will.
        trash_deletes_for_good: vault.service.trash_deletes_for_good(),
    }
}

/// `vault` as a row of `chaveiro status`: its status with its name, lock timer, the
/// events that lock it, and whether quick unlock is on.
pub(crate) fn row_of(
    daemon: &DaemonState,
    vault: &OpenVault,
    served: &ServedKeys<'_>,
) -> chaveiro_proto::VaultRow {
    let quick_unlock = vault
        .service
        .capabilities()
        .quick_unlock
        .then(|| quick_unlock_status_of(daemon, vault).ok().map(|held| held.enabled))
        .flatten();
    chaveiro_proto::VaultRow {
        name: vault.name.clone(),
        status: status_among(daemon, vault, served),
        lock_after: daemon
            .vault_lock_after(&vault.name)
            .map_or_else(|| "never".to_owned(), chaveiro_core::duration::format_duration),
        relock_on: daemon
            .vault_relock_events(vault, served)
            .iter()
            .map(ToString::to_string)
            .collect(),
        quick_unlock,
    }
}

/// Answers `vault-status`.
pub(crate) fn status(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    open_vault(state, caller).map(|vault| status_of(state, vault))
}

/// A record about the vault as a whole, on behalf of `caller`.
pub(crate) fn vault_event(
    action: AuditAction,
    outcome: AuditOutcome,
    account: &str,
    caller: &Caller<'_>,
) -> AuditEvent {
    caller_event(
        AuditEvent { subject: Some(account.to_owned()), ..AuditEvent::new(action, outcome) },
        caller,
    )
}

/// `record` with where a control request came from: the local machine, since the control
/// channel takes no forwarded clients, and the program that sent it; and the vault it is
/// about, unless the record names one already.
pub(crate) fn caller_event(record: AuditEvent, caller: &Caller<'_>) -> AuditEvent {
    AuditEvent {
        vault: record.vault.or_else(|| caller.audit_vault.map(str::to_owned)),
        origin: Some("local".to_owned()),
        process: caller.requester.process.as_ref().map(|process| AuditProcess {
            pid: process.pid,
            name: process.name.clone(),
            executable: process.executable.clone(),
            ancestors: process.ancestors.clone(),
        }),
        ..record
    }
}

/// How the audit log classes a question that was not accepted.
pub(crate) const fn audit_outcome_of(outcome: &QuestionOutcome) -> AuditOutcome {
    match outcome {
        QuestionOutcome::Accepted => AuditOutcome::Allowed,
        QuestionOutcome::NoPrompter | QuestionOutcome::RecentlyDenied(_) => AuditOutcome::Refused,
        QuestionOutcome::Stopped(_) | QuestionOutcome::Failed(_) => AuditOutcome::Failed,
        QuestionOutcome::Denied
        | QuestionOutcome::TooManyAttempts
        | QuestionOutcome::TimedOut
        | QuestionOutcome::Cancelled => AuditOutcome::Denied,
    }
}

/// Records how a question ended, as the `event` of its outcome with the reason added. A
/// question that leaves no record ([`QuestionOutcome::is_worth_recording`]) gets none here.
pub(crate) fn record_question(
    state: &DaemonState,
    outcome: &QuestionOutcome,
    event: impl FnOnce(AuditOutcome) -> AuditEvent,
) {
    if outcome.is_worth_recording() {
        state.audit.record(AuditEvent {
            reason: outcome.audit_reason().map(str::to_owned),
            ..event(audit_outcome_of(outcome))
        });
    }
}

/// Why `operation` did not happen, when the question for `wanted` that `asker` asked
/// ended with anything but an accepted answer. The error carries the audit log's reason.
pub(crate) fn not_answered(
    operation: &str,
    wanted: &str,
    outcome: QuestionOutcome,
    asker: Prompter,
) -> ControlError {
    let reason = outcome.audit_reason();
    let (place, refused) = match asker {
        Prompter::Terminal => ("in the terminal", "it was refused"),
        Prompter::Graphical | Prompter::Unavailable => ("in the dialog", "the dialog was denied"),
    };
    let (code, received) = match outcome {
        QuestionOutcome::Accepted | QuestionOutcome::Cancelled => {
            (ErrorCode::NotApproved, "the request was withdrawn".to_owned())
        }
        QuestionOutcome::Denied => (ErrorCode::NotApproved, refused.to_owned()),
        QuestionOutcome::RecentlyDenied(_) => (
            ErrorCode::NotApproved,
            "no dialog: the same request was refused a moment ago; wait a few seconds before \
             asking again"
                .to_owned(),
        ),
        QuestionOutcome::TooManyAttempts => {
            (ErrorCode::NotApproved, "a wrong one too many times".to_owned())
        }
        QuestionOutcome::TimedOut => (ErrorCode::NotApproved, "no answer in time".to_owned()),
        QuestionOutcome::NoPrompter => (
            ErrorCode::NotApproved,
            "no way to ask: no dialog can open, as the prompter is missing or there is no \
             graphical session, and the client offered no terminal"
                .to_owned(),
        ),
        QuestionOutcome::Stopped(reason) | QuestionOutcome::Failed(reason) => {
            (ErrorCode::Failed, reason)
        }
    };
    let error = ControlError::new(
        code,
        format!("({operation}): expected {wanted} {place} | received: {received}"),
    );
    match reason {
        Some(reason) => error.with_reason(reason),
        None => error,
    }
}

/// What the master password typed in a dialog of `vault` comes to: it unlocks a locked
/// vault and is checked against an unlocked one.
pub(crate) fn judge_master_password(
    vault: &OpenVault,
    response: &prompt::PromptResponse,
) -> Judgement {
    let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
    match vault.service.prove_password(password) {
        Ok(()) => Judgement::Accept,
        Err(VaultError::WrongPassword) => {
            Judgement::Wrong(prompt::Rejection::WrongMasterPassword.into())
        }
        Err(VaultError::Unavailable(reason)) => Judgement::Stop(reason),
    }
}

/// The answer to a request that needs an account on this device, when there is none.
pub(super) fn logged_out(vault: &OpenVault, wanted: &str) -> ControlError {
    let message = match vault.service.state() {
        // A source without a login is not logged out: it cannot be read, and says why.
        VaultState::LoggedOut { reason: Some(reason) } if !vault.service.capabilities().login => {
            format!(
                "(vault {}): expected a vault that can be read to {wanted} | received: {reason}",
                vault.source
            )
        }
        _ => format!(
            "(vault {}): expected a logged-in account to {wanted} | received: logged out",
            vault.source
        ),
    };
    ControlError::new(ErrorCode::VaultLoggedOut, message)
}

/// The answer to a request for something the vault's source cannot do. Nothing was asked
/// of the user.
pub(super) fn not_for_this_vault(
    vault: &OpenVault,
    operation: chaveiro_proto::SourceOperation,
) -> ControlError {
    operation.refusal(&vault.source, vault.kind)
}

/// Answers `vault-sync`: brings the vault from the server and serves what it holds now.
pub(crate) fn sync(state: &DaemonState, caller: &Caller<'_>) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().sync {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::Sync));
    }
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "sync")),
        VaultState::Locked { .. } => {
            // A sync is checked against the keys of the vault, which a locked one lacks.
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to sync | received: locked; \
                     {} first",
                    vault.source,
                    vault.command("unlock")
                ),
            ));
        }
        VaultState::Unlocked { .. } => {}
    }
    vault.service.sync().map_err(|error| {
        let message = sync_failure_message(
            &vault.source,
            &error,
            vault.service.keyring_problem().as_deref(),
            &vault.command("login"),
        );
        ControlError::new(ErrorCode::Failed, message)
    })?;
    // The answer shows the keys the sync brought.
    state.rebuild_keys();
    Ok(status_of(state, vault))
}

/// What `vault-sync` answers when `error` ended it. `keyring_problem` is
/// [`VaultService::keyring_problem`](crate::vault::VaultService::keyring_problem), and
/// `login_command` the command that logs the vault in.
fn sync_failure_message(
    source: &str,
    error: &SyncError,
    keyring_problem: Option<&str>,
    login_command: &str,
) -> String {
    match (error, keyring_problem) {
        // The server asked for nothing: the keyring that may hold the session was not in use.
        (SyncError::LoginRequired(reason), Some(problem)) => format!(
            "(vault sync): expected a stored session | received: {reason}; {}",
            keyring_advice(problem, login_command)
        ),
        (SyncError::LoginRequired(reason), None) => format!(
            "(vault sync): expected a session the server accepts | received: {reason}; \
             {login_command} starts a new one"
        ),
        (other, _) => {
            format!("(vault sync): expected the vault from {source} | received: {other}")
        }
    }
}

/// What to do when the session may be in a keyring the agent could not use, for the end of
/// a message: why the agent kept to files, and the two ways out. `problem` is the reason of
/// [`VaultService::keyring_problem`](crate::vault::VaultService::keyring_problem).
pub(super) fn keyring_advice(problem: &str, login_command: &str) -> String {
    format!(
        "the keyring that may hold it was not in use when the agent started ({problem}); \
         unlock the keyring and restart the agent (`chaveiro stop`, then `chaveiro-agent`), \
         or {login_command} starts a new session"
    )
}

/// The sync nobody asked for: after an unlock, and at the configured interval. It takes
/// an unlocked vault whose session the server still accepts, and reports to the daemon's
/// log; `vault-status` shows a failure until a sync works. Call it on a thread from
/// [`scrubbing_thread`](chaveiro_core::secret::scrubbing_thread): no request loop wipes the
/// stack after it, so it does.
pub(crate) fn sync_unattended(vault: &OpenVault) {
    let watch = vault.service.newer_copy_watch();
    if watch.is_none() && !vault.service.capabilities().sync {
        return;
    }
    if !matches!(vault.service.state(), VaultState::Unlocked { login_required: false, .. }) {
        return;
    }
    // Asked last: the watch reports a change once, and only an unlocked vault can use it.
    // Not asked for a sync about to be refused, which would take the change with it and
    // leave nothing for the sync held back until the source is approved.
    if !vault.service.refuses_network() && watch.is_some_and(|watch| !watch.has_newer_copy()) {
        return;
    }
    match vault.service.sync() {
        Ok(()) if watch.is_some() => {
            diagnostics::info(format_args!("vault {}: changed, read again", vault.source));
        }
        Ok(()) => diagnostics::info(format_args!("vault {}: synced", vault.source)),
        // The vault was locked or replaced meanwhile: there is nothing to report.
        Err(SyncError::Superseded(_)) => {}
        Err(error) if watch.is_some() => diagnostics::warning(format_args!(
            "vault {}: changed and not read again: {error}",
            vault.source
        )),
        Err(error) => {
            diagnostics::warning(format_args!("vault {}: sync failed: {error}", vault.source));
        }
    }
    // A sync opens the user key and reads every item with it.
    chaveiro_core::secret::scrub_stack();
}

/// The vault `caller` asks about, unlocked `to` do something with it: a locked one is
/// unlocked first when `prompt` allows a dialog, and refused with `locked_reason` otherwise.
/// A list has no such reason.
pub(super) fn open_unlocked_vault<'state>(
    state: &'state DaemonState,
    caller: &Caller<'_>,
    prompt: bool,
    to: &str,
    locked_reason: Option<&str>,
) -> Result<&'state OpenVault, ControlError> {
    let vault = open_vault(state, caller)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, to)),
        VaultState::Locked { .. } if !prompt => {
            let error = ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to {to} without asking | received: \
                     locked",
                    vault.source
                ),
            );
            return Err(match locked_reason {
                Some(reason) => error.with_reason(reason),
                None => error,
            });
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    Ok(vault)
}

/// Answers `vault-unlock`: asks the user for the master password and unlocks with it.
pub(crate) fn unlock(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    let account = match vault.service.state() {
        VaultState::Unlocked { .. } => return Ok(status_of(state, vault)),
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "unlock")),
        VaultState::Locked { email, .. } => email,
    };

    // The dialog of a signature may unlock the vault while this request waits behind it:
    // then there is nothing left to ask.
    let no_longer_needed = || (caller.hung_up)() || vault.service.state().is_unlocked();
    // Touch ID first, when quick unlock is on: the daemon asks for it itself, and the
    // password dialog follows only if it did not unlock.
    let mut touch_id_notice = None;
    match unlock_with_local_quick_unlock(state, vault, &account, caller, &no_longer_needed) {
        LocalQuickUnlock::Unlocked => {
            state.rebuild_keys();
            return Ok(status_of(state, vault));
        }
        LocalQuickUnlock::Notice(line) => touch_id_notice = Some(line),
        LocalQuickUnlock::Nothing => {}
    }
    // Windows Hello first, when quick unlock is on and the dialog can run it.
    let VaultQuickUnlockOffer { check, notice } =
        quick_unlock_offer(state, vault, &no_longer_needed);
    let notice = notice.or(touch_id_notice);
    let (check, mut pending) = match check {
        Some((check, pending)) => (Some(check), Some(pending)),
        None => (None, None),
    };
    let question = Question {
        quick_unlock: check,
        quick_unlock_notice: notice,
        ..caller.question(
            prompt::Ask::MasterPassword,
            vault.dialog_subject(&account),
            prompt::Action::Unlock,
            state.vault_name_for_dialog(vault),
            vault.service.unapproved_source_for_unlock(),
        )
    };
    let mut quick_unlocked = false;
    let outcome =
        state.agent.ask_question(question, caller.terminal, &no_longer_needed, &mut |response| {
            // The check is answered once; a password after it, or instead, drops the turn
            // the pending unlock holds.
            let pending = pending.take();
            match (&response.quick_unlock, pending) {
                (Some(answer), Some(pending)) => {
                    let provider = CheckAnswer::new(answer);
                    let record =
                        vault_event(AuditAction::Unlock, AuditOutcome::Allowed, &account, caller);
                    // Windows Hello, run by the dialog: it has no login password variant.
                    match finish_quick_unlock(&*state.audit, record, pending, &provider, false) {
                        Ok(_) => {
                            quick_unlocked = true;
                            Judgement::Accept
                        }
                        Err(failure) => Judgement::Retry(Said::words(fallback_line_for(
                            vault.quick_unlock.mechanism(),
                            &failure,
                        ))),
                    }
                }
                (Some(_), None) => Judgement::Retry(Said::words(QUICK_UNLOCK_SPENT)),
                (None, _) => judge_master_password(vault, response),
            }
        });

    if quick_unlocked {
        // Recorded by `finish_quick_unlock`, approved by Windows Hello.
    } else if outcome == QuestionOutcome::Accepted {
        state.audit.record(AuditEvent {
            approval: Some("master-password".to_owned()),
            ..vault_event(AuditAction::Unlock, AuditOutcome::Allowed, &account, caller)
        });
    } else if vault.service.state().is_unlocked() {
        // Unlocked by the dialog in front of this one, which has its own record.
    } else {
        record_question(state, &outcome, |outcome| {
            vault_event(AuditAction::Unlock, outcome, &account, caller)
        });
        let asker = state.agent.prompter_with(caller.terminal);
        return Err(not_answered("vault unlock", "the master password", outcome, asker));
    }
    // The answer shows the keys under the policies the unlock revealed.
    state.rebuild_keys();
    Ok(status_of(state, vault))
}

/// What `vault`'s unlock dialog is offered of quick unlock: nothing unless the dialog runs
/// Windows Hello, and nothing where the daemon asks itself. `give_up` ends the wait for
/// another quick unlock's dialog, when the caller went away or the vault opened meanwhile.
fn quick_unlock_offer<'vault>(
    state: &DaemonState,
    vault: &'vault OpenVault,
    give_up: &dyn Fn() -> bool,
) -> VaultQuickUnlockOffer<'vault> {
    // A system that asks in the daemon (Touch ID) has had its turn in `unlock`.
    if vault.quick_unlock.runs_in_daemon() || !state.agent.dialog_runs_quick_unlock() {
        return VaultQuickUnlockOffer::default();
    }
    offer_quick_unlock(
        &vault.service,
        &*vault.quick_unlock,
        &state.quick_unlock_settings(&vault.name),
        &vault.source,
        give_up,
    )
}

/// What an unlock the daemon asks the user for itself (Touch ID) came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LocalQuickUnlock {
    /// The vault is unlocked.
    Unlocked,
    /// The vault is not; the line says why, for the password dialog that follows.
    Notice(String),
    /// Nothing was asked: quick unlock is off, runs in the dialog, or is not offered now.
    Nothing,
}

/// Unlocks `vault` with the provider its system runs in the daemon, if it has one and
/// quick unlock is on, by the rules the dialog's check follows: the age limit, the password
/// first after a restart when the configuration asks, and one quick unlock at a time.
/// The unlock is recorded as `finish_quick_unlock` does, with `approval: quick-unlock`.
///
/// A cancelled prompt or a refused key leaves the password dialog to the caller, with the
/// line that says what happened. A key the enclave no longer opens has deleted the
/// envelope by then.
pub(crate) fn unlock_with_local_quick_unlock(
    state: &DaemonState,
    vault: &OpenVault,
    account: &str,
    caller: &Caller<'_>,
    give_up: &dyn Fn() -> bool,
) -> LocalQuickUnlock {
    let settings = state.quick_unlock_settings(&vault.name);
    if password_comes_first(&vault.service, &settings) {
        return LocalQuickUnlock::Nothing;
    }
    let Some(credential) = vault.service.quick_unlock_credential() else {
        return LocalQuickUnlock::Nothing;
    };
    let asks_pin = vault.quick_unlock.asks_pin();
    let local = vault.quick_unlock.local_provider(&credential);
    if local.is_none() && !asks_pin {
        return LocalQuickUnlock::Nothing;
    }
    let mechanism = vault.quick_unlock.mechanism();
    if let Err(reason) = vault.quick_unlock.ready() {
        diagnostics::info(format_args!(
            "vault {}: quick unlock not offered: {reason}",
            vault.source
        ));
        return LocalQuickUnlock::Nothing;
    }
    match startable_quick_unlock(&vault.service, &settings.limits, &vault.source, give_up) {
        Ok(Some(pending)) => {
            let Some(provider) = local else {
                let request = PinRequest { credential: &credential, account, settings: &settings };
                return unlock_with_pin(state, vault, &request, pending, caller, give_up);
            };
            let record = vault_event(AuditAction::Unlock, AuditOutcome::Allowed, account, caller);
            match finish_quick_unlock(
                &*state.audit,
                record,
                pending,
                &*provider,
                settings.login_password,
            ) {
                Ok(_) => LocalQuickUnlock::Unlocked,
                Err(failure) => LocalQuickUnlock::Notice(fallback_line_for(mechanism, &failure)),
            }
        }
        Ok(None) => LocalQuickUnlock::Nothing,
        Err(notice) => LocalQuickUnlock::Notice(notice),
    }
}

/// What the dialog that asks for the TPM PIN of one vault is about.
struct PinRequest<'a> {
    credential: &'a str,
    account: &'a str,
    settings: &'a QuickUnlockSettings,
}

/// A dialog that asks for a PIN for `vault`, under `action`.
fn pin_question(
    state: &DaemonState,
    vault: &OpenVault,
    account: &str,
    caller: &Caller<'_>,
    action: prompt::Action,
) -> Question {
    caller.question(
        prompt::Ask::Pin,
        vault.dialog_subject(account),
        action,
        state.vault_name_for_dialog(vault),
        vault.service.unapproved_source_for_unlock(),
    )
}

/// [`unlock_with_local_quick_unlock`] for a system that takes a PIN: the daemon's dialog
/// asks for it, and asks again after a wrong one, each of which the TPM has counted. A
/// dialog that is closed, or that cannot open, leaves the master password.
fn unlock_with_pin<'vault>(
    state: &DaemonState,
    vault: &'vault OpenVault,
    request: &PinRequest<'_>,
    pending: PendingQuickUnlock<'vault>,
    caller: &Caller<'_>,
    give_up: &dyn Fn() -> bool,
) -> LocalQuickUnlock {
    let PinRequest { credential, account, settings } = *request;
    let mechanism = vault.quick_unlock.mechanism();
    let mut pending = Some(pending);
    let mut unlocked = false;
    let mut notice = None;
    let question = pin_question(state, vault, account, caller, prompt::Action::UnlockWithPin);
    let outcome = state.agent.ask_question(question, None, give_up, &mut |response| {
        let pin = response.secret.as_ref().map_or("", prompt::Secret::expose);
        if pin.is_empty() {
            return Judgement::Wrong(prompt::Rejection::TypePin.into());
        }
        // A wrong PIN used up the pending unlock: start another.
        let next = match pending.take() {
            Some(pending) => Ok(Some(pending)),
            None => {
                startable_quick_unlock(&vault.service, &settings.limits, &vault.source, give_up)
            }
        };
        let (started, provider) = match (
            next,
            vault.quick_unlock.provider_with_pin(credential, Zeroizing::new(pin.to_owned())),
        ) {
            (Ok(Some(started)), Some(provider)) => (started, provider),
            (Err(line), _) => {
                notice = Some(line);
                return Judgement::Accept;
            }
            _ => return Judgement::Accept,
        };
        let record = vault_event(AuditAction::Unlock, AuditOutcome::Allowed, account, caller);
        match finish_quick_unlock(&*state.audit, record, started, &*provider, false) {
            Ok(_) => unlocked = true,
            Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains(tpm_pin::WRONG_PIN) => {
                return Judgement::Wrong(prompt::Rejection::WrongPin.into());
            }
            Err(failure) => notice = Some(fallback_line_for(mechanism, &failure)),
        }
        Judgement::Accept
    });
    // Hand the quick unlock turn back before the password dialog.
    drop(pending);
    if unlocked {
        LocalQuickUnlock::Unlocked
    } else if let Some(line) = notice {
        LocalQuickUnlock::Notice(line)
    } else if outcome == QuestionOutcome::Accepted {
        LocalQuickUnlock::Nothing
    } else if outcome == QuestionOutcome::TooManyAttempts {
        LocalQuickUnlock::Notice(prompt::Rejection::TpmPinWrong.english().to_owned())
    } else {
        LocalQuickUnlock::Notice(fallback_line_for(mechanism, &QuickUnlockFailure::Cancelled))
    }
}

/// Asks in the daemon's dialog for the new PIN of `vault`'s quick unlock, twice, as it
/// cannot be read back from the TPM. It comes back sealed, as the dialog for the master
/// password is next: a lock of the vault ends it.
fn ask_new_pin<'vault>(
    state: &DaemonState,
    vault: &'vault OpenVault,
    account: &str,
    caller: &Caller<'_>,
) -> Result<WaitingSecret<'vault>, ControlError> {
    // The TPM counts guesses and the age limit is this program's own: what keeps the vault
    // from whoever has the computer is how many PINs there are to guess.
    let mut first: Option<WaitingSecret<'vault>> = None;
    for confirming in [false, true] {
        let action = prompt::Action::ChooseQuickUnlockPin { confirming };
        let question = pin_question(state, vault, account, caller, action);
        let outcome = state.agent.ask_question(question, None, caller.hung_up, &mut |response| {
            let pin = response.secret.as_ref().map_or("", prompt::Secret::expose);
            if pin.is_empty() {
                return Judgement::Wrong(prompt::Rejection::TypePin.into());
            }
            if !vault.service.state().is_unlocked() {
                return Judgement::Stop(ENROLMENT_ON_A_LOCKED_VAULT.to_owned());
            }
            match &first {
                Some(first) => match first.open() {
                    Ok(chosen) if *chosen == pin.as_bytes() => Judgement::Accept,
                    Ok(_) => Judgement::Wrong(prompt::Rejection::PinsDiffer.into()),
                    Err(error) => pin_did_not_open(&error),
                },
                None if pin.chars().count() < MIN_NEW_PIN_CHARS => {
                    Judgement::Wrong(prompt::Rejection::PinTooShort.into())
                }
                None => match vault.service.seal_while_waiting(pin.as_bytes()) {
                    Ok(sealed) => {
                        first = Some(sealed);
                        Judgement::Accept
                    }
                    Err(error) => Judgement::Stop(error.to_string()),
                },
            }
        });
        if outcome != QuestionOutcome::Accepted {
            let asker = state.agent.prompter_with(None);
            return Err(not_answered("turn quick unlock on", "a new PIN", outcome, asker));
        }
    }
    first.ok_or_else(|| {
        ControlError::new(
            ErrorCode::Failed,
            "(quick unlock): expected the new PIN from the dialog | received: none",
        )
    })
}

/// Ends the dialog of a quick unlock set-up whose new PIN does not open again: the vault was
/// locked since, also when it is unlocked again, or the sealing failed.
fn pin_did_not_open(error: &SealError) -> Judgement {
    Judgement::Stop(match error {
        SealError::SessionEnded { .. } => ENROLMENT_ON_A_LOCKED_VAULT.to_owned(),
        other => other.to_string(),
    })
}

/// Finishes the quick unlock `pending` with what `provider` holds, and records it in
/// `record`, the unlock record of the request with its account and origin filled in:
/// `approval` is `quick-unlock`, the user's proof being the Windows Hello prompt.
///
/// A cancelled prompt is recorded as denied, a failure as failed, with the reason. An
/// unlock that another one beat records nothing, as that one recorded itself. The caller
/// rebuilds the key list after a success, since the policies are known only now.
///
/// `login_password` is the vault's `quick_unlock_login_password` in effect: without it, a
/// Touch ID key that also opens with the Mac's login password is refused, whatever path
/// left it in place.
pub(crate) fn finish_quick_unlock(
    audit: &dyn AuditSink,
    record: AuditEvent,
    pending: PendingQuickUnlock<'_>,
    provider: &dyn QuickUnlockKeyProvider,
    login_password: bool,
) -> Result<QuickUnlockOutcome, QuickUnlockFailure> {
    let context = if login_password {
        ProviderContext::default().accepting_device_password()
    } else {
        ProviderContext::default()
    };
    let result = pending.finish(provider, &context);
    let (outcome, reason, approval) = match &result {
        Ok(QuickUnlockOutcome::Unlocked) => (AuditOutcome::Allowed, None, Some("quick-unlock")),
        // Another unlock got there first: it recorded itself, and this one did nothing.
        Ok(QuickUnlockOutcome::AlreadyUnlocked) => return result,
        Err(QuickUnlockFailure::Cancelled) => (AuditOutcome::Denied, Some("cancelled"), None),
        Err(QuickUnlockFailure::Invalidated(_)) => {
            (AuditOutcome::Failed, Some("invalidated"), None)
        }
        Err(
            QuickUnlockFailure::Unavailable(_)
            | QuickUnlockFailure::WrongPassword
            | QuickUnlockFailure::NotEnrolled,
        ) => (AuditOutcome::Failed, Some("unavailable"), None),
        // A lock, logout or disable came while the prompt was open: the user said yes to
        // something that no longer applies, and the vault stayed as they left it.
        Err(QuickUnlockFailure::Superseded(_)) => (AuditOutcome::Failed, Some("superseded"), None),
        Err(QuickUnlockFailure::Expired { .. }) => (AuditOutcome::Failed, Some("expired"), None),
    };
    audit.record(AuditEvent {
        outcome,
        reason: reason.map(str::to_owned),
        approval: approval.map(str::to_owned),
        ..record
    });
    result
}

/// What quick unlock is doing for `vault`, judged by the configuration in effect.
pub(crate) fn quick_unlock_status_of(
    state: &DaemonState,
    vault: &OpenVault,
) -> Result<VaultQuickUnlock, ControlError> {
    let settings = state.quick_unlock_settings(&vault.name);
    let held = vault.service.quick_unlock_status(&settings.limits).map_err(|error| {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault {}): expected to read the quick unlock record | received: {error}",
                vault.source
            ),
        )
    })?;
    let now = unix_now();
    let (enabled, unusable, expires_in_seconds) = match held {
        QuickUnlockStatus::NotEnrolled => (false, None, None),
        QuickUnlockStatus::Enrolled { password_proved_at, .. } => (
            true,
            None,
            Some(
                password_proved_at
                    .saturating_add(settings.limits.max_age_seconds)
                    .saturating_sub(now),
            ),
        ),
        QuickUnlockStatus::Unusable { reason } => (true, Some(reason), None),
    };
    // Touch ID is asked by the daemon; Windows Hello by the dialog, which must be in use.
    let runs_in_daemon = vault.quick_unlock.runs_in_daemon();
    let unavailable = match vault.quick_unlock.availability() {
        Availability::Available if !runs_in_daemon && !state.agent.dialog_runs_quick_unlock() => {
            Some(
                "the dialog that runs Windows Hello is not in use: chaveiro's own prompter is \
                 needed"
                    .to_owned(),
            )
        }
        Availability::Available => None,
        Availability::Unavailable { reason } => Some(reason),
    };
    // What the key held was made with, which differs from the setting until quick unlock is
    // turned on again after the setting changed.
    let key_login_password = vault
        .service
        .quick_unlock_credential()
        .filter(|_| enabled)
        .and_then(|credential| vault.quick_unlock.key_accepts_login_password(&credential));
    Ok(VaultQuickUnlock {
        enabled,
        unusable,
        unavailable,
        expires_in_seconds,
        needs_password_first: enabled && password_comes_first(&vault.service, &settings),
        max_age_seconds: settings.limits.max_age_seconds,
        login_password: settings.login_password,
        key_login_password,
        // The warning says what unlocks the vault: while a key is held that is what the key
        // allows, not what the setting asks of the next one.
        warning: vault
            .quick_unlock
            .mechanism()
            .warning(
                settings.max_age,
                settings.after_restart,
                key_login_password.unwrap_or(settings.login_password),
            )
            .into(),
    })
}

/// Answers `vault-quick-unlock-status`.
pub(crate) fn quick_unlock_status(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultQuickUnlock, ControlError> {
    let vault = open_vault(state, caller)?;
    quick_unlock_status_of(state, vault)
}

/// Answers `vault-quick-unlock-enable`: the daemon's dialog shows what the user gives up,
/// takes the master password and has Windows Hello make the credential. Never in a
/// terminal: the dialog runs Windows Hello over its own window.
pub(crate) fn enable_quick_unlock(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultQuickUnlock, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().quick_unlock {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::TurnQuickUnlockOn));
    }
    let account = match vault.service.state() {
        VaultState::Unlocked { email, .. } => email,
        VaultState::Locked { .. } => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to turn quick unlock on | received: \
                     locked; unlock it first",
                    vault.source
                ),
            ));
        }
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "turn quick unlock on")),
    };
    let mechanism = vault.quick_unlock.mechanism();
    let refused = |received: &str| {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(quick unlock): expected {} ready to use | received: {received}",
                mechanism.name()
            ),
        )
    };
    if let Availability::Unavailable { reason } = vault.quick_unlock.availability() {
        return Err(refused(&reason));
    }
    let settings = state.quick_unlock_settings(&vault.name);
    // The login password is a choice of Touch ID: a file that asks for it elsewhere is
    // refused here, not silently ignored, as the dialog would then promise too much.
    if settings.login_password
        && let Some(reason) = chaveiro_core::quick_unlock::login_password_refusal(mechanism)
    {
        return Err(ControlError::new(ErrorCode::Failed, reason));
    }
    let credential = vault
        .service
        .quick_unlock_credential()
        .ok_or_else(|| logged_out(vault, "turn quick unlock on"))?;
    // Touch ID is asked by the daemon after the dialog took the password; Windows Hello is
    // run by the dialog, which must be there. A PIN goes to its provider once the password
    // is typed.
    let new_pin = if vault.quick_unlock.asks_pin() {
        Some(ask_new_pin(state, vault, &account, caller)?)
    } else {
        None
    };
    let local = vault.quick_unlock.local_provider(&credential);
    let in_the_dialog = new_pin.is_none() && local.is_none();
    if in_the_dialog && !state.agent.dialog_runs_quick_unlock() {
        return Err(refused(
            "no dialog that runs Windows Hello: chaveiro's own prompter is needed, in a \
             graphical session",
        ));
    }
    let pending = vault
        .service
        .start_enable_quick_unlock()
        .map_err(|failure| refused(&failure.to_string()))?;
    let question = Question {
        quick_unlock: in_the_dialog.then(|| {
            check(prompt::QuickUnlockMode::Enrol, credential.clone(), pending.challenge())
        }),
        ..caller.question(
            prompt::Ask::MasterPassword,
            vault.dialog_subject(&account),
            prompt::Action::EnableQuickUnlock {
                max_age_seconds: settings.limits.max_age_seconds,
                password_after_restart: !settings.after_restart,
                login_password: settings.login_password,
            },
            state.vault_name_for_dialog(vault),
            vault.service.unapproved_source_for_unlock(),
        )
    };
    let mut pending = Some(pending);
    let mut enabled = false;
    // The key is made with the access control the setting says now, which is why changing
    // the setting is done by enrolling again: the old key keeps the one it was made with.
    let context = if settings.login_password {
        ProviderContext::default().accepting_device_password()
    } else {
        ProviderContext::default()
    };
    // No terminal: the dialog takes the password, and runs Windows Hello when it is the
    // one that does.
    let outcome =
        state.agent.ask_question_giving(question, None, caller.hung_up, &mut |response| {
            let with_pin = match new_pin.as_ref().map(WaitingSecret::open) {
                Some(Ok(pin)) => {
                    // What was sealed is a `str`, so this copies it as it is.
                    let pin = Zeroizing::new(String::from_utf8_lossy(&pin[..]).into_owned());
                    vault.quick_unlock.provider_with_pin(&credential, pin)
                }
                Some(Err(error)) => return pin_did_not_open(&error),
                None => None,
            };
            let local = with_pin.as_deref().or(local.as_deref());
            let enrolment = Enrolment { credential: &credential, local, context: &context };
            judge_enrolment(vault, &mut pending, response, &enrolment, &mut enabled)
        });
    // The dialog or the provider may have made a key before the enrolment was cancelled or
    // failed. Without an envelope it serves nothing, so it is deleted: best effort, and
    // without a prompt. With one, from before or from an enrolment this one waited for, the
    // key is the envelope's and stays. An unfinished enrolment still holds the turn here,
    // so no other can store an envelope between the look and the deletion.
    if !enabled
        && matches!(
            vault.service.quick_unlock_status(&settings.limits),
            Ok(QuickUnlockStatus::NotEnrolled)
        )
    {
        vault.quick_unlock.forget(&credential);
    }
    drop(pending);

    if enabled {
        state.audit.record(AuditEvent {
            purpose: Some(QUICK_UNLOCK_ON.to_owned()),
            approval: Some("master-password".to_owned()),
            ..vault_event(AuditAction::Policy, AuditOutcome::Allowed, &account, caller)
        });
        return quick_unlock_status_of(state, vault);
    }
    record_question(state, &outcome, |outcome| AuditEvent {
        purpose: Some(QUICK_UNLOCK_ON.to_owned()),
        ..vault_event(AuditAction::Policy, outcome, &account, caller)
    });
    let asker = state.agent.prompter_with(None);
    let answer = format!("the master password and {}", mechanism.name());
    Err(not_answered("turn quick unlock on", &answer, outcome, asker))
}

/// The purpose of the record of turning quick unlock on.
pub(crate) const QUICK_UNLOCK_ON: &str = "quick-unlock on";

/// The purpose of the record of turning quick unlock off.
pub(crate) const QUICK_UNLOCK_OFF: &str = "quick-unlock off";

/// What an enrolment dialog's answers are judged with: the vault's credential name, the
/// provider the daemon asks itself (Touch ID), and the context the new key is made with.
#[derive(Clone, Copy)]
struct Enrolment<'a> {
    credential: &'a str,
    local: Option<&'a dyn QuickUnlockKeyProvider>,
    context: &'a ProviderContext,
}

/// The line of an enrolment dialog whose vault was locked while it was open.
const ENROLMENT_ON_A_LOCKED_VAULT: &str =
    "The vault was locked while this dialog was open. Unlock it and turn quick unlock on again.";

/// What an answer to the enrolment dialog comes to. The vault must still be unlocked:
/// nothing here unlocks it, so typing the password cannot open a vault someone locked
/// meanwhile. The enrolment proves the password, once; a wrong one leaves it to try again
/// with the signature the dialog keeps, and a Windows Hello check that did not sign leaves
/// it too, for the dialog to run again.
///
/// With a `local` provider (Touch ID) the dialog runs no check: the provider is asked here,
/// after the password proved right, and a prompt the user cancelled or a key that could
/// not be made leaves the dialog open with the reason, as a check that did not sign does.
/// The password is not held while it asks: the dialog sends it again with the next answer.
fn judge_enrolment(
    vault: &OpenVault,
    pending: &mut Option<PendingQuickUnlockEnrolment<'_>>,
    response: prompt::PromptResponse,
    enrolment: &Enrolment<'_>,
    enabled: &mut bool,
) -> Judgement {
    let Enrolment { credential, local, context } = *enrolment;
    if !vault.service.state().is_unlocked() {
        return Judgement::Stop(ENROLMENT_ON_A_LOCKED_VAULT.to_owned());
    }
    let mechanism = vault.quick_unlock.mechanism();
    let from_dialog;
    let provider: &dyn QuickUnlockKeyProvider = if let Some(local) = local {
        local
    } else {
        let Some(answer) = &response.quick_unlock else {
            return Judgement::Stop(
                "(quick unlock): expected the dialog to run Windows Hello | received: no answer from it"
                    .to_owned(),
            );
        };
        if let Some(failure) = unsigned(answer) {
            return Judgement::Retry(Said::words(enrolment_line_for(mechanism, &failure)));
        }
        from_dialog = CheckAnswer::new(answer);
        &from_dialog
    };
    let Some(started) = pending.as_mut() else {
        return Judgement::Stop(
            "(quick unlock): expected one enrolment per dialog | received: a second one".to_owned(),
        );
    };
    let typed = response.secret.as_ref().map_or("", prompt::Secret::expose);
    let password = Zeroizing::new(typed.to_owned());
    drop(response);
    let challenge = *started.challenge();
    match started.finish(password, provider, context) {
        Ok(()) => {
            // The envelope carrying `challenge` is written: the keys of earlier enrolments
            // open nothing now, and one may take the login password the setting no longer
            // allows. Done while the turn is held, so an enrolment that follows keeps its key.
            vault.quick_unlock.drop_other_enrolments(credential, &challenge);
            *pending = None;
            *enabled = true;
            Judgement::Accept
        }
        Err(QuickUnlockFailure::WrongPassword) => {
            Judgement::Wrong(prompt::Rejection::WrongMasterPassword.into())
        }
        // A lock between the check above and the finish.
        Err(QuickUnlockFailure::Superseded(_)) if !vault.service.state().is_unlocked() => {
            Judgement::Stop(ENROLMENT_ON_A_LOCKED_VAULT.to_owned())
        }
        Err(failure @ (QuickUnlockFailure::Cancelled | QuickUnlockFailure::Unavailable(_)))
            if local.is_some() =>
        {
            Judgement::Retry(Said::words(enrolment_line_for(mechanism, &failure)))
        }
        Err(failure) => Judgement::Stop(failure.to_string()),
    }
}

/// Answers `vault-quick-unlock-disable`: deletes the envelope and the Windows Hello
/// credential. Asks nothing: it only takes a way in away.
pub(crate) fn disable_quick_unlock(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultQuickUnlock, ControlError> {
    let vault = open_vault(state, caller)?;
    let account = match vault.service.state() {
        VaultState::LoggedOut { .. } => return quick_unlock_status_of(state, vault),
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
    };
    let was_on = !matches!(
        vault.service.quick_unlock_status(&state.quick_unlock_settings(&vault.name).limits),
        Ok(QuickUnlockStatus::NotEnrolled)
    );
    // Without a name there is no credential to delete: the account is logged out.
    let credential = vault.service.quick_unlock_credential().unwrap_or_default();
    let provider = Forgetting { system: &*vault.quick_unlock, credential };
    let removed = vault.service.disable_quick_unlock(&provider);
    if was_on || removed.is_err() {
        state.audit.record(AuditEvent {
            purpose: Some(QUICK_UNLOCK_OFF.to_owned()),
            reason: removed.is_err().then(|| "unavailable".to_owned()),
            ..vault_event(
                AuditAction::Policy,
                if removed.is_ok() { AuditOutcome::Allowed } else { AuditOutcome::Failed },
                &account,
                caller,
            )
        });
    }
    removed.map_err(|error| {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault {}): expected quick unlock turned off | received: {error}",
                vault.source
            ),
        )
    })?;
    quick_unlock_status_of(state, vault)
}

/// Answers `vault-lock`. Without a vault named, every vault locks, and the answer is the
/// status of the default one, or of the first.
pub(crate) fn lock(state: &DaemonState, caller: &Caller<'_>) -> Result<VaultStatus, ControlError> {
    if caller.vault.is_some() || state.vaults().len() < 2 {
        let vault = open_vault(state, caller)?;
        lock_on_request(state, vault, caller);
        return Ok(status_of(state, vault));
    }
    for vault in state.vaults() {
        lock_on_request(state, vault, caller);
    }
    state.default_or_first_vault().map(|vault| status_of(state, vault)).ok_or_else(|| {
        // Not reached: there are at least two.
        ControlError::new(ErrorCode::NoVault, "(vault lock): expected a vault | received: none")
    })
}

/// Answers `vault-logout`: the account leaves this device.
pub(crate) fn logout(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().login {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::LogOut));
    }
    let account = match vault.service.state() {
        VaultState::LoggedOut { .. } => return Ok(status_of(state, vault)),
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
    };
    let removed = vault.service.logout();
    let outcome = if removed.is_ok() { AuditOutcome::Allowed } else { AuditOutcome::Failed };
    state.audit.record(AuditEvent {
        reason: Some(if removed.is_ok() { "user" } else { "unavailable" }.to_owned()),
        ..vault_event(AuditAction::Logout, outcome, &account, caller)
    });
    // The vault's keys are gone from the list, whatever could not be removed from disk.
    state.rebuild_keys();
    removed.map_err(|error| {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault logout): expected the offline copy and the session removed | received: {error}"
            ),
        )
    })?;
    Ok(status_of(state, vault))
}

/// Locks `vault` because the user asked. Returns whether it was unlocked.
pub(crate) fn lock_on_request(state: &DaemonState, vault: &OpenVault, caller: &Caller<'_>) -> bool {
    // Asked whatever the state: a login on the network counts the request and locks what
    // it comes back with.
    if !vault.service.lock(LOCKED_BY_USER) {
        return false;
    }
    let email = locked_account(vault);
    state.audit.record(AuditEvent {
        reason: Some(LOCKED_BY_USER.to_owned()),
        // Named here: `ssh lock` and a lock of every vault are no request about one.
        vault: vault.audit_name(),
        ..vault_event(AuditAction::Lock, AuditOutcome::Allowed, &email, caller)
    });
    state.rebuild_keys();
    true
}

/// Locks `vault` without anybody asking: it went unused for too long, or the session
/// changed. `reason` goes to the audit log. Returns whether the vault was unlocked. The
/// key list follows as after any change of the vault.
pub(crate) fn lock_unattended(state: &DaemonState, vault: &OpenVault, reason: &str) -> bool {
    // Asked whatever the state, as `lock_on_request` is.
    if !vault.service.lock(reason) {
        return false;
    }
    record_unattended_lock(state, vault, reason);
    true
}

/// The audit word for a lock the user asked for.
const LOCKED_BY_USER: &str = "user";

/// Records a lock that the latest login applied when it came back, because one was asked
/// for while it was on the network. The record names the cause of that request, as the
/// lock would have had the vault been unlocked then. Records nothing when the login
/// applied no lock.
pub(crate) fn record_lock_applied_by_login(state: &DaemonState, vault: &OpenVault) {
    if let Some(reason) = vault.service.take_lock_applied_by_login() {
        record_unattended_lock(state, vault, &reason);
    }
}

fn record_unattended_lock(state: &DaemonState, vault: &OpenVault, reason: &str) {
    state.audit.record(AuditEvent {
        subject: Some(locked_account(vault)),
        reason: Some(reason.to_owned()),
        vault: vault.audit_name(),
        ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
    });
    diagnostics::info(format_args!("vault {}: locked ({reason})", vault.source));
}

/// The email of the account `vault` holds, for the audit record of a lock that just
/// happened; empty if a logout came in between.
fn locked_account(vault: &OpenVault) -> String {
    match vault.service.state() {
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
        VaultState::LoggedOut { .. } => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::respond;
    use crate::daemon::tests::{Sandbox, VAULT_SECTION, listed_keys, sign_a_file_with};
    use crate::daemon::{Daemon, Replacements};
    use crate::test_support::freed_memory::following_live_blocks;
    use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};
    use crate::vault::quick_unlock::fake::FakeQuickUnlockSystem;
    use crate::vault::tests::{FakeVaultAccount, MASTER_PASSWORD, service};
    use crate::vault::{QuickUnlockLimits, QuickUnlockSystem, TpmPinSystem, VaultService};
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use chaveiro_core::policy::{Gate, KeyPolicy};
    use chaveiro_platform::tpm::TpmSealer;
    use chaveiro_proto::{Request, Response};
    use chaveiro_ssh::agent::Requester;
    use chaveiro_vault::account::{FakeQuickUnlockProvider, ProviderError, QuickUnlockKeyProvider};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A daemon over a locked fake vault whose dialog gives `answers`.
    fn locked_vault(name: &str, answers: &[DialogAnswer]) -> (Sandbox, Daemon, ScriptedDialog) {
        let sandbox = Sandbox::new(name, VAULT_SECTION);
        let dialog = ScriptedDialog::answering(answers);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(FakeVaultAccount::locked())),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        (sandbox, daemon, dialog)
    }

    #[test]
    fn a_locked_vault_is_unlocked_for_a_request_only_when_it_may_ask() {
        let (_sandbox, daemon, dialog) =
            locked_vault("open-unlocked", &[DialogAnswer::Secret(MASTER_PASSWORD)]);
        let requester = Requester::default();
        let caller = client_caller(&requester);
        let open = |prompt, reason| {
            open_unlocked_vault(daemon.state(), &caller, prompt, "list its items", reason)
        };

        for reason in [None, Some("vault-locked")] {
            let refused = open(false, reason).err().unwrap();
            assert_eq!(
                (refused.code, refused.reason.as_deref()),
                (ErrorCode::VaultLocked, reason),
                "{refused:?}"
            );
            assert!(
                refused.message.ends_with(
                    "expected an unlocked vault to list its items without asking | received: \
                     locked"
                ),
                "received: {}",
                refused.message
            );
        }
        assert!(dialog.shown().is_empty(), "(may not ask): expected no dialog");

        assert!(
            open(true, None).unwrap().service.state().is_unlocked(),
            "(may ask): expected it open"
        );
        assert_eq!(dialog.shown().len(), 1, "(may ask): expected one dialog");
    }

    #[test]
    fn a_question_is_recorded_with_its_reason_unless_it_was_a_later_paused_retry() {
        use chaveiro_core::refusal_pause::PausedRetry;

        let (sandbox, daemon, _dialog) = locked_vault("record-question", &[]);
        for outcome in [
            QuestionOutcome::TimedOut,
            QuestionOutcome::RecentlyDenied(PausedRetry::First),
            QuestionOutcome::RecentlyDenied(PausedRetry::Later),
        ] {
            record_question(daemon.state(), &outcome, |outcome| {
                AuditEvent::new(AuditAction::Unlock, outcome)
            });
        }

        let log = std::fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        let recorded: Vec<(String, String)> = log
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .map(|event| {
                let text = |key: &str| event[key].as_str().unwrap_or_default().to_owned();
                (text("outcome"), text("reason"))
            })
            .collect();
        let expected = [("denied", "timeout"), ("refused", "recently-denied")]
            .map(|(outcome, reason)| (outcome.to_owned(), reason.to_owned()));
        assert_eq!(recorded, expected, "(audit log)");
    }

    /// An audit sink that keeps what it is given.
    #[derive(Default)]
    struct CollectedAudit(Mutex<Vec<AuditEvent>>);

    impl AuditSink for CollectedAudit {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    impl CollectedAudit {
        fn events(&self) -> Vec<AuditEvent> {
            self.0.lock().unwrap().clone()
        }
    }

    /// A vault of the fake account, locked, with quick unlock turned on or not.
    fn quick_vault(
        account: FakeVaultAccount,
        provider: &FakeQuickUnlockProvider,
        enrolled: bool,
    ) -> OpenVault {
        let (service, _changes) = service(account);
        if enrolled {
            service
                .enable_quick_unlock(MASTER_PASSWORD, provider, &ProviderContext::default())
                .unwrap();
        }
        open(service)
    }

    fn open(service: Arc<VaultService>) -> OpenVault {
        OpenVault {
            name: "default".into(),
            named_table: false,
            source: "https://vault.example.com".into(),
            configured_source: chaveiro_core::config::VaultSource::Bitwarden {
                server: "https://vault.example.com".into(),
                email: None,
            },
            key_file_in_use: Mutex::new(None),
            kind: chaveiro_proto::VaultKind::Bitwarden,
            service,
            quick_unlock: Arc::new(FakeQuickUnlockSystem::default()),
            credential_store: None,
            credential_store_in_files: false,
        }
    }

    #[test]
    fn a_sync_that_needs_a_login_blames_the_keyring_only_when_it_was_passed_over() {
        let ended = SyncError::LoginRequired("no stored session".into());
        let problem =
            "(secret service collection \"Login\"): expected it unlocked | received: locked";

        let server_wants_it = sync_failure_message(
            "https://vault.example.com",
            &ended,
            None,
            "`chaveiro vault login`",
        );
        assert_eq!(
            server_wants_it,
            "(vault sync): expected a session the server accepts | received: no stored \
             session; `chaveiro vault login` starts a new one"
        );

        let keyring_message = sync_failure_message(
            "https://vault.example.com",
            &ended,
            Some(problem),
            "`chaveiro vault login`",
        );
        for wanted in [
            "(vault sync): expected a stored session | received: no stored session;",
            problem,
            "unlock the keyring and restart the agent",
            "`chaveiro vault login` starts a new session",
        ] {
            assert!(
                keyring_message.contains(wanted),
                "(sync with a keyring problem): expected {wanted:?} | received: {keyring_message}"
            );
        }
        assert!(
            !keyring_message.contains("server accepts"),
            "(sync with a keyring problem): expected the server not blamed | received: {keyring_message}"
        );

        // Another failure keeps its words.
        let offline =
            SyncError::Unavailable("(server): expected an answer | received: none".into());
        assert_eq!(
            sync_failure_message(
                "https://vault.example.com",
                &offline,
                Some(problem),
                "`chaveiro vault login`"
            ),
            "(vault sync): expected the vault from https://vault.example.com | received: \
             (server): expected an answer | received: none"
        );
    }

    /// Starts and finishes a quick unlock as the unlock dialog does, `provider` standing in
    /// for its answer.
    fn quick_unlock_as_caller(
        vault: &OpenVault,
        audit: &CollectedAudit,
        provider: &FakeQuickUnlockProvider,
    ) -> Result<(), QuickUnlockFailure> {
        let requester = Requester::default();
        let caller = client_caller(&requester);
        match vault.service.start_quick_unlock(&QuickUnlockLimits::default())? {
            Some(pending) => {
                let record = vault_event(
                    AuditAction::Unlock,
                    AuditOutcome::Allowed,
                    "ana@example.com",
                    &caller,
                );
                finish_quick_unlock(audit, record, pending, provider, false).map(drop)
            }
            None => Ok(()),
        }
    }

    #[test]
    fn a_quick_unlock_is_audited_as_an_unlock_approved_by_the_system_prompt() {
        let provider = FakeQuickUnlockProvider::new();
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, true);
        let audit = CollectedAudit::default();
        quick_unlock_as_caller(&vault, &audit, &provider).unwrap();
        assert!(vault.service.state().is_unlocked());
        let events = audit.events();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].action, AuditAction::Unlock);
        assert_eq!(events[0].outcome, AuditOutcome::Allowed);
        assert_eq!(events[0].approval.as_deref(), Some("quick-unlock"));
        assert_eq!(events[0].subject.as_deref(), Some("ana@example.com"));
        assert_eq!(events[0].origin.as_deref(), Some("local"));
    }

    #[test]
    fn a_cancelled_or_failed_quick_unlock_is_audited_and_leaves_the_vault_locked() {
        let provider = FakeQuickUnlockProvider::new();
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, true);
        let audit = CollectedAudit::default();

        provider.fail_next_derive(ProviderError::Cancelled);
        assert_eq!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Cancelled)
        );
        provider.fail_next_derive(ProviderError::Failed { reason: "the TPM timed out".into() });
        assert!(matches!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Unavailable(_))
        ));
        provider.lose_credential();
        assert!(matches!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::Invalidated(_))
        ));
        assert!(!vault.service.state().is_unlocked());

        let seen: Vec<_> = audit
            .events()
            .into_iter()
            .map(|event| (event.outcome, event.reason, event.approval))
            .collect();
        assert_eq!(
            seen,
            [
                (AuditOutcome::Denied, Some("cancelled".to_owned()), None),
                (AuditOutcome::Failed, Some("unavailable".to_owned()), None),
                (AuditOutcome::Failed, Some("invalidated".to_owned()), None),
            ]
        );
    }

    #[test]
    fn a_quick_unlock_with_nothing_to_do_or_nothing_asked_is_not_audited() {
        let provider = FakeQuickUnlockProvider::new();
        let audit = CollectedAudit::default();

        // No envelope: no prompt was shown.
        let vault = quick_vault(FakeVaultAccount::locked(), &provider, false);
        assert_eq!(
            quick_unlock_as_caller(&vault, &audit, &provider),
            Err(QuickUnlockFailure::NotEnrolled)
        );

        // Unlocked already.
        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        quick_unlock_as_caller(&vault, &audit, &provider).unwrap();

        // Logged out.
        let vault = quick_vault(FakeVaultAccount::logged_out(), &provider, false);
        let refused = quick_unlock_as_caller(&vault, &audit, &provider);
        assert!(
            matches!(&refused, Err(QuickUnlockFailure::Unavailable(reason)) if reason.contains("expected a locked vault")),
            "(logged out): expected a refusal naming the state | received: {refused:?}"
        );
        assert_eq!(provider.derives(), 0, "(nothing to do): expected no prompt");
        assert!(audit.events().is_empty(), "{:?}", audit.events());
    }

    #[test]
    fn the_unattended_sync_leaves_a_vault_it_cannot_sync_alone() {
        let account = FakeVaultAccount::locked();
        let server = account.server();
        let (service, _changes) = service(account);
        let vault = open(service);

        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 0, "(locked vault): expected no sync started");

        vault.service.prove_password(MASTER_PASSWORD).unwrap();
        sync_unattended(&vault);
        assert_eq!(server.fetches(), 1);

        // The server ended the session: asking again every interval would get the same
        // answer, so it waits for the login.
        server.fail_syncs_with(Some(SyncError::LoginRequired("the session ended".into())));
        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 2);
        sync_unattended(&vault);
        assert_eq!(server.syncs_started(), 2, "(login due): expected no sync started");
        assert_eq!(vault.service.sync_problem().as_deref(), Some("the session ended"));
    }

    /// Regression: the thread of a sync held back until the source was approved ended with
    /// what the sync left on its stack.
    #[test]
    fn the_unattended_sync_wipes_what_it_left_on_the_stack() {
        let account = FakeVaultAccount::locked().already_unlocked();
        let server = account.server();
        let (service, _changes) = service(account);
        let vault = open(service);
        server.mark_the_stack();

        sync_unattended(&vault);

        let left = crate::test_support::stack_residue::residue_below();
        assert_eq!(server.fetches(), 1, "(sync): expected one");
        assert_eq!(left, 0, "(marker bytes left): expected 0 | received: {left}");
    }

    /// A daemon whose vault is the fake account, whose dialog runs the Windows Hello check
    /// and answers from a script, and whose Windows Hello is a fake.
    struct QuickDaemon {
        sandbox: Sandbox,
        daemon: Daemon,
        dialog: ScriptedDialog,
        system: Arc<FakeQuickUnlockSystem>,
    }

    impl QuickDaemon {
        fn start(
            name: &str,
            extra: &str,
            account: FakeVaultAccount,
            answers: &[DialogAnswer],
        ) -> Self {
            let dialog = ScriptedDialog::answering(answers).running_quick_unlock();
            Self::start_with_dialog(name, extra, account, dialog)
        }

        /// As [`QuickDaemon::start`], with `dialog` as the daemon's dialog, which may not
        /// run the check.
        fn start_with_dialog(
            name: &str,
            extra: &str,
            account: FakeVaultAccount,
            dialog: ScriptedDialog,
        ) -> Self {
            Self::start_over(name, extra, account, dialog, FakeQuickUnlockSystem::default())
        }

        /// As the bundled dialog of a Mac: it runs no check, shows the line about quick
        /// unlock and the button of a key's dialog, and the daemon asks `provider` itself, as
        /// it asks Touch ID. With `turned_on` the provider holds a credential, as one that
        /// quick unlock was turned on with.
        fn start_in_the_daemon(
            name: &str,
            extra: &str,
            account: FakeVaultAccount,
            answers: &[DialogAnswer],
            provider: &Arc<FakeQuickUnlockProvider>,
            turned_on: bool,
        ) -> Self {
            if turned_on {
                provider
                    .enrol(&crate::vault::tests::FAKE_CHALLENGE, &ProviderContext::default())
                    .unwrap();
            }
            let dialog = ScriptedDialog::answering(answers).offering_the_daemon_quick_unlock();
            Self::start_in_the_daemon_with_dialog(name, extra, account, dialog, provider)
        }

        /// As [`QuickDaemon::start_in_the_daemon`], with `dialog` as the daemon's dialog.
        fn start_in_the_daemon_with_dialog(
            name: &str,
            extra: &str,
            account: FakeVaultAccount,
            dialog: ScriptedDialog,
            provider: &Arc<FakeQuickUnlockProvider>,
        ) -> Self {
            let system = FakeQuickUnlockSystem::in_the_daemon(Arc::clone(provider));
            Self::start_over(name, extra, account, dialog, system)
        }

        fn start_over(
            name: &str,
            extra: &str,
            account: FakeVaultAccount,
            dialog: ScriptedDialog,
            system: FakeQuickUnlockSystem,
        ) -> Self {
            let sandbox = Sandbox::new(name, &format!("{VAULT_SECTION}{extra}"));
            let system = Arc::new(system);
            let replacements = Replacements {
                approver: Some(Box::new(dialog.clone())),
                vault_account: Some(Box::new(account)),
                quick_unlock_system: Some(Arc::clone(&system) as Arc<dyn QuickUnlockSystem>),
                ..Replacements::default()
            };
            let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
            Self { sandbox, daemon, dialog, system }
        }

        fn call(&self, request: &Request) -> Response {
            let requester = Requester::default();
            respond(self.daemon.state(), request, &client_caller(&requester))
        }

        fn quick_unlock(&self, request: &Request) -> VaultQuickUnlock {
            match self.call(request) {
                Response::VaultQuickUnlock(held) => held,
                other => panic!(
                    "({}): expected vault-quick-unlock | received: {other:?}",
                    request.name()
                ),
            }
        }

        /// The name the daemon gives the account's Windows Hello key: in the namespace of
        /// this sandbox's directories.
        fn credential(&self) -> String {
            chaveiro_core::quick_unlock::credential_name(
                &self.sandbox.options.paths.credential_namespace,
                crate::vault::tests::FAKE_CREDENTIAL_ID,
            )
        }

        fn vault_state(&self) -> chaveiro_proto::VaultState {
            match self.call(&Request::VaultStatus) {
                Response::Vault(status) => status.state,
                other => panic!("(vault-status): expected vault | received: {other:?}"),
            }
        }

        fn audit(&self) -> Vec<String> {
            std::fs::read_to_string(self.sandbox.options.paths.audit_log())
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// Asks for a file signature with the first key served, the vault's own, over the
        /// agent's endpoint, as `ssh-keygen -Y sign` does. Returns the reply.
        fn sign_with_the_vault_key(&self) -> Vec<u8> {
            let keys = listed_keys(&self.sandbox.request(&[11]));
            let (blob, name) = keys.first().expect("(key list): expected the vault key");
            assert_eq!(name, "deploy", "(key list): expected the vault key first");
            sign_a_file_with(&self.sandbox, blob)
        }
    }

    /// A locked account holding the SSH key `deploy`, whose item carries `policy`.
    fn account_with_key(policy: KeyPolicy) -> FakeVaultAccount {
        FakeVaultAccount::locked().with_key("item-1", "deploy", policy)
    }

    /// Asserts `reply` is a signature, `SSH_AGENT_SIGN_RESPONSE`.
    fn assert_signature(reply: &[u8], case: &str) {
        assert_eq!(
            reply.first(),
            Some(&14),
            "({case}): expected SIGN_RESPONSE 14 | received: {reply:?}"
        );
    }

    /// The audit lines of `action`.
    fn lines_of(audit: &[String], action: &str) -> Vec<String> {
        let needle = format!(r#""action":"{action}""#);
        audit.iter().filter(|line| line.contains(&needle)).cloned().collect()
    }

    #[test]
    fn a_signature_with_a_locked_vault_key_offers_windows_hello_and_signs() {
        let account = account_with_key(KeyPolicy::vault_default()).with_quick_unlock();
        let running =
            QuickDaemon::start("quick-unlock-sign", "", account, &[DialogAnswer::Check(signed())]);

        assert_signature(&running.sign_with_the_vault_key(), "signature after Windows Hello");

        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one | received: {shown:?}");
        assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
        assert!(
            matches!(shown[0].action, prompt::Action::SshSignature { .. }),
            "(dialog action): expected a signature | received: {:?}",
            shown[0].action
        );
        let check = shown[0].quick_unlock.as_ref().expect("(dialog): expected a check");
        assert_eq!(check.mode, prompt::QuickUnlockMode::Unlock);
        assert_eq!(check.challenge, STANDARD.encode(crate::vault::tests::FAKE_CHALLENGE));
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);

        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert_eq!(unlocks.len(), 1, "(unlock records): expected one | received: {audit:?}");
        for expected in [
            r#""outcome":"allowed""#,
            r#""approval":"quick-unlock""#,
            r#""subject":"ana@example.com""#,
            r#""origin":"local""#,
        ] {
            assert!(
                unlocks[0].contains(expected),
                "(unlock record): expected {expected} | received: {}",
                unlocks[0]
            );
        }
        let signs = lines_of(&audit, "sign");
        assert_eq!(signs.len(), 1, "(sign records): expected one | received: {audit:?}");
        assert!(
            signs[0].contains(r#""approval":"quick-unlock""#)
                && signs[0].contains(r#""subject":"deploy""#),
            "(sign record): expected deploy approved by quick unlock | received: {}",
            signs[0]
        );
    }

    #[test]
    fn a_key_whose_gate_wants_the_master_password_asks_for_it_after_windows_hello() {
        let carried = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
        let account = account_with_key(carried).with_quick_unlock();
        let answers = [DialogAnswer::Check(signed()), DialogAnswer::Secret(MASTER_PASSWORD)];
        let running = QuickDaemon::start("quick-unlock-sign-master", "", account, &answers);

        assert_signature(&running.sign_with_the_vault_key(), "signature after both");

        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one, answered twice | received: {shown:?}");
        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert!(
            unlocks.len() == 1 && unlocks[0].contains(r#""approval":"quick-unlock""#),
            "(unlock record): expected the quick unlock | received: {audit:?}"
        );
        let signs = lines_of(&audit, "sign");
        assert!(
            signs.len() == 1 && signs[0].contains(r#""approval":"master-password""#),
            "(sign record): expected the typed master password | received: {audit:?}"
        );
    }

    #[test]
    fn a_key_whose_gate_wants_the_master_password_is_refused_on_windows_hello_alone() {
        let carried = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
        let account = account_with_key(carried).with_quick_unlock();
        // Windows Hello, then nothing: the dialog times out waiting for the password.
        let running = QuickDaemon::start(
            "quick-unlock-sign-master-alone",
            "",
            account,
            &[DialogAnswer::Check(signed())],
        );

        let reply = running.sign_with_the_vault_key();

        assert_eq!(
            reply,
            [5],
            "(Windows Hello alone): expected SSH_AGENT_FAILURE 5 | received: {reply:?}"
        );
        // The unlock stands: only the signature was not approved.
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);
        let signs = lines_of(&running.audit(), "sign");
        assert!(
            signs.len() == 1 && signs[0].contains(r#""reason":"timeout""#),
            "(sign record): expected a refusal for want of an answer | received: {signs:?}"
        );
    }

    #[test]
    fn a_key_dialog_offers_no_check_from_another_prompter_or_in_a_remote_session() {
        let password = [DialogAnswer::Secret(MASTER_PASSWORD)];
        let account = || account_with_key(KeyPolicy::vault_default()).with_quick_unlock();

        let running = QuickDaemon::start_with_dialog(
            "quick-unlock-sign-other-prompter",
            "",
            account(),
            ScriptedDialog::answering(&password),
        );
        assert_signature(&running.sign_with_the_vault_key(), "another prompter");
        let shown = running.dialog.shown();
        assert_eq!(
            (shown[0].quick_unlock.as_ref(), shown[0].quick_unlock_notice.as_ref()),
            (None, None),
            "(another prompter): expected the password dialog alone"
        );

        let running = QuickDaemon::start("quick-unlock-sign-remote", "", account(), &password);
        running.system.refuse("Windows Hello does not work in a remote desktop session");
        assert_signature(&running.sign_with_the_vault_key(), "remote session");
        assert!(running.dialog.shown()[0].quick_unlock.is_none(), "(remote): expected no check");
        assert!(
            lines_of(&running.audit(), "sign")[0].contains(r#""approval":"master-password""#),
            "(remote): expected the password to approve"
        );
    }

    #[test]
    fn a_key_dialog_after_quick_unlock_expired_says_why_windows_hello_is_gone() {
        let account =
            account_with_key(KeyPolicy::vault_default()).with_expired_quick_unlock(14 * 24 * 3600);
        let running = QuickDaemon::start(
            "quick-unlock-sign-expired",
            "",
            account,
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
        );

        assert_signature(&running.sign_with_the_vault_key(), "after expiry");

        let shown = running.dialog.shown();
        assert_eq!(shown[0].quick_unlock, None, "(expired): expected no check");
        assert_eq!(
            shown[0].quick_unlock_notice.as_deref(),
            Some("Quick unlock turned off after 14 days. Turn it on again once unlocked.")
        );
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn windows_hello_answered_after_a_lock_in_a_key_dialog_is_thrown_away() {
        let account = account_with_key(KeyPolicy::vault_default()).with_quick_unlock();
        let answers = [DialogAnswer::Check(signed()), DialogAnswer::Secret(MASTER_PASSWORD)];
        let running = QuickDaemon::start("quick-unlock-sign-lock", "", account, &answers);
        let service = Arc::clone(&running.daemon.state().default_vault().unwrap().service);
        let locked_meanwhile = Arc::new(std::sync::atomic::AtomicBool::new(false));
        running.dialog.while_open({
            let locked_meanwhile = Arc::clone(&locked_meanwhile);
            move || {
                // Locked already: the lock request counts all the same.
                service.lock("user");
                locked_meanwhile.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });

        // The password typed after it still unlocks, as in `chaveiro vault unlock`.
        assert_signature(&running.sign_with_the_vault_key(), "password after the lock");

        assert!(locked_meanwhile.load(std::sync::atomic::Ordering::SeqCst));
        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert!(
            unlocks.len() == 1
                && unlocks[0].contains(r#""outcome":"failed""#)
                && unlocks[0].contains(r#""reason":"superseded""#),
            "(unlock record): expected the thrown-away quick unlock | received: {audit:?}"
        );
        let signs = lines_of(&audit, "sign");
        assert!(
            signs.len() == 1 && signs[0].contains(r#""approval":"master-password""#),
            "(sign record): expected the typed password | received: {audit:?}"
        );
    }

    /// A daemon whose vault takes a TPM PIN, with a fake TPM; `answers` are the dialog's
    /// after the ones that unlock the vault, turn quick unlock on with a PIN and lock it.
    fn tpm_pin_daemon(name: &str, answers: &[DialogAnswer]) -> (Sandbox, Daemon, ScriptedDialog) {
        let (sandbox, daemon, dialog) = unlocked_tpm_pin_daemon(name, answers);
        for request in [Request::VaultQuickUnlockEnable, Request::VaultLock, Request::VaultUnlock] {
            expect_an_answer(&daemon, &request);
        }
        (sandbox, daemon, dialog)
    }

    fn expect_an_answer(daemon: &Daemon, request: &Request) {
        let requester = Requester::default();
        let response = respond(daemon.state(), request, &client_caller(&requester));
        assert!(
            !matches!(response, Response::Error(_)),
            "({}): expected an answer | received: {response:?}",
            request.name()
        );
    }

    /// [`tpm_pin_daemon`] with the vault unlocked and quick unlock not turned on yet.
    fn unlocked_tpm_pin_daemon(
        name: &str,
        answers: &[DialogAnswer],
    ) -> (Sandbox, Daemon, ScriptedDialog) {
        use crate::vault::touch_id::testing::SharedMaterialStore;
        use crate::vault::tpm_pin::fake::FakeSealer;

        let tpm: Arc<dyn TpmSealer> = Arc::new(FakeSealer::default());
        let system = TpmPinSystem::new(
            Arc::new(move || Ok(Arc::clone(&tpm))),
            Box::new(SharedMaterialStore::default()),
        );
        let mut script = vec![
            DialogAnswer::Secret(MASTER_PASSWORD),
            // Too short, then the new PIN twice and the master password.
            DialogAnswer::Secret("24681"),
            DialogAnswer::Secret("246813"),
            DialogAnswer::Secret("246813"),
            DialogAnswer::Secret(MASTER_PASSWORD),
        ];
        script.extend_from_slice(answers);
        // What the bundled prompter shows on Linux.
        let dialog = ScriptedDialog::answering(&script).showing_the_quick_unlock_notice();
        let sandbox = Sandbox::new(name, VAULT_SECTION);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(account_with_key(KeyPolicy::vault_default()))),
            quick_unlock_system: Some(Arc::new(system) as Arc<dyn QuickUnlockSystem>),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        expect_an_answer(&daemon, &Request::VaultUnlock);
        (sandbox, daemon, dialog)
    }

    /// Regression: a new PIN stayed in the clear while the dialogs after it were open.
    #[test]
    fn a_new_pin_is_not_held_in_the_clear_while_the_next_dialogs_are_open() {
        let (_sandbox, daemon, dialog) = unlocked_tpm_pin_daemon("tpm-pin-held", &[]);
        let held = dialog.copies_held_while_open("246813", 3);

        following_live_blocks(|| expect_an_answer(&daemon, &Request::VaultQuickUnlockEnable));

        assert_eq!(
            *held.lock().unwrap(),
            [0, 0, 0],
            "(copies of the new PIN held in the dialogs for it, for it again and for the \
             password): expected none"
        );
    }

    /// The PIN is sealed for as long as the vault stays open: a lock ends the set-up, also
    /// when the vault is unlocked again before the next answer.
    #[test]
    fn a_lock_after_the_new_pin_ends_turning_quick_unlock_on() {
        let (_sandbox, daemon, dialog) = unlocked_tpm_pin_daemon("tpm-pin-locked", &[]);
        let service = Arc::clone(&daemon.state().vault_for(None).unwrap().service);
        let confirming = dialog.clone();
        dialog.while_open(move || {
            confirming.while_open(move || {
                assert!(service.lock("test"), "(lock in the dialog): expected it unlocked before");
                service.prove_password(MASTER_PASSWORD).unwrap();
            });
        });
        let requester = Requester::default();

        let refused = enable_quick_unlock(daemon.state(), &client_caller(&requester)).unwrap_err();

        assert!(
            refused.message.contains(ENROLMENT_ON_A_LOCKED_VAULT),
            "(lock after the first PIN): expected the lock named | received: {refused}"
        );
    }

    #[test]
    fn a_tpm_pin_is_chosen_twice_and_then_unlocks_with_a_wrong_one_asked_again() {
        // The unlock after the enrolment: a typo, then the PIN.
        let (_sandbox, daemon, dialog) = tpm_pin_daemon(
            "tpm-pin-unlock",
            &[DialogAnswer::Secret("246814"), DialogAnswer::Secret("246813")],
        );

        let asked: Vec<prompt::Action> =
            dialog.shown().into_iter().map(|request| request.action).collect();
        assert!(
            matches!(
                asked.as_slice(),
                [
                    prompt::Action::Unlock,
                    prompt::Action::ChooseQuickUnlockPin { confirming: false },
                    prompt::Action::ChooseQuickUnlockPin { confirming: true },
                    prompt::Action::EnableQuickUnlock { .. },
                    prompt::Action::UnlockWithPin,
                ]
            ),
            "(dialogs): expected the unlock, the PIN twice, the password and one PIN dialog | \
             received: {asked:?}"
        );
        assert_eq!(
            dialog.refusals(),
            [prompt::Rejection::PinTooShort.english(), prompt::Rejection::WrongPin.english()],
            "(lines of the PIN dialogs)"
        );
        assert!(daemon.state().vault_for(None).unwrap().service.state().is_unlocked());
    }

    #[test]
    fn three_wrong_tpm_pins_leave_the_password_with_a_line_that_says_so() {
        let (_sandbox, daemon, dialog) = tpm_pin_daemon(
            "tpm-pin-wrong",
            &[
                DialogAnswer::Secret("000000"),
                DialogAnswer::Secret("000001"),
                DialogAnswer::Secret("000002"),
                DialogAnswer::Secret(MASTER_PASSWORD),
            ],
        );

        let password = dialog.shown().pop().unwrap();
        assert_eq!(password.ask, prompt::Ask::MasterPassword);
        assert_eq!(
            password.quick_unlock_notice.as_deref(),
            Some(prompt::Rejection::TpmPinWrong.english()),
            "(line of the password dialog after three wrong PINs)"
        );
        let requester = Requester::default();
        let held =
            respond(daemon.state(), &Request::VaultQuickUnlockStatus, &client_caller(&requester));
        assert!(
            matches!(&held, Response::VaultQuickUnlock(held) if held.enabled),
            "(quick unlock): expected still on | received: {held:?}"
        );
    }

    /// What the dialog answers when its Touch ID button is pressed.
    fn pressed() -> DialogAnswer {
        DialogAnswer::Check(prompt::QuickUnlockAnswer::Pressed)
    }

    /// A daemon on a Mac whose vault is locked and holds the SSH key `deploy`, with Touch ID
    /// turned on; `answers` are the dialog's.
    fn touch_id_key_daemon(
        name: &str,
        extra: &str,
        policy: KeyPolicy,
        answers: &[DialogAnswer],
    ) -> (QuickDaemon, Arc<FakeQuickUnlockProvider>) {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let account = account_with_key(policy).with_quick_unlock();
        let running =
            QuickDaemon::start_in_the_daemon(name, extra, account, answers, &provider, true);
        (running, provider)
    }

    #[test]
    fn a_signature_with_a_locked_vault_key_offers_touch_id_as_a_button_and_signs() {
        let (running, provider) =
            touch_id_key_daemon("touch-id-sign", "", KeyPolicy::vault_default(), &[pressed()]);

        assert_signature(&running.sign_with_the_vault_key(), "signature after Touch ID");

        // The dialog only carries the button: the daemon asks Touch ID once it is pressed.
        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one | received: {shown:?}");
        assert_eq!(shown[0].ask, prompt::Ask::MasterPassword);
        let check = shown[0].quick_unlock.as_ref().expect("(dialog): expected a check");
        assert_eq!(check.mode, prompt::QuickUnlockMode::UnlockInDaemon);
        assert_eq!(check.credential, running.credential());
        assert_eq!(provider.derives(), 1, "(Touch ID prompts): expected one, after the press");
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);

        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert_eq!(unlocks.len(), 1, "(unlock records): expected one | received: {audit:?}");
        for expected in [
            r#""outcome":"allowed""#,
            r#""approval":"quick-unlock""#,
            r#""subject":"ana@example.com""#,
            r#""origin":"local""#,
        ] {
            assert!(
                unlocks[0].contains(expected),
                "(unlock record): expected {expected} | received: {}",
                unlocks[0]
            );
        }
        let signs = lines_of(&audit, "sign");
        assert!(
            signs.len() == 1
                && signs[0].contains(r#""approval":"quick-unlock""#)
                && signs[0].contains(r#""subject":"deploy""#),
            "(sign record): expected deploy approved by quick unlock | received: {signs:?}"
        );
    }

    #[test]
    fn a_cancelled_touch_id_in_a_key_dialog_falls_back_to_the_password_with_one_line() {
        let (running, provider) = touch_id_key_daemon(
            "touch-id-sign-cancelled",
            "",
            KeyPolicy::vault_default(),
            &[pressed(), DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        provider.fail_next_derive(ProviderError::Cancelled);

        assert_signature(&running.sign_with_the_vault_key(), "password after Touch ID");

        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one, answered twice | received: {shown:?}");
        assert_eq!(
            running.dialog.refusals(),
            [prompt::Rejection::TouchIdCancelled.english()],
            "(line over the password field): expected the cancelled Touch ID"
        );
        // Cancelled, not turned off: the next unlock asks Touch ID again.
        assert!(running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert!(
            unlocks.len() == 1
                && unlocks[0].contains(r#""outcome":"denied""#)
                && unlocks[0].contains(r#""reason":"cancelled""#),
            "(unlock record): expected the cancelled Touch ID | received: {audit:?}"
        );
        let signs = lines_of(&audit, "sign");
        assert!(
            signs.len() == 1 && signs[0].contains(r#""approval":"master-password""#),
            "(sign record): expected the typed password | received: {audit:?}"
        );
    }

    #[test]
    fn a_touch_id_key_that_stopped_opening_turns_quick_unlock_off_in_a_key_dialog() {
        let (running, provider) = touch_id_key_daemon(
            "touch-id-sign-invalidated",
            "",
            KeyPolicy::vault_default(),
            &[pressed(), DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        provider.lose_credential();

        assert_signature(&running.sign_with_the_vault_key(), "password after a lost key");

        assert_eq!(
            running.dialog.refusals(),
            [prompt::Rejection::TouchIdTurnedOff.english()],
            "(line over the password field): expected the new-fingerprint line"
        );
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn a_key_whose_gate_wants_the_master_password_asks_for_it_after_touch_id() {
        let carried = KeyPolicy { gate: Gate::Master, burst: false, ..KeyPolicy::vault_default() };
        let (running, _provider) = touch_id_key_daemon(
            "touch-id-sign-master",
            "",
            carried,
            &[pressed(), DialogAnswer::Secret(MASTER_PASSWORD)],
        );

        assert_signature(&running.sign_with_the_vault_key(), "signature after both");

        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert!(
            unlocks.len() == 1 && unlocks[0].contains(r#""approval":"quick-unlock""#),
            "(unlock record): expected the quick unlock | received: {audit:?}"
        );
        let signs = lines_of(&audit, "sign");
        assert!(
            signs.len() == 1 && signs[0].contains(r#""approval":"master-password""#),
            "(sign record): expected the typed master password | received: {audit:?}"
        );
    }

    #[test]
    fn a_key_dialog_after_touch_id_expired_says_why_it_is_gone() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let account =
            account_with_key(KeyPolicy::vault_default()).with_expired_quick_unlock(14 * 24 * 3600);
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-sign-expired",
            "",
            account,
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            true,
        );

        assert_signature(&running.sign_with_the_vault_key(), "after expiry");

        let shown = running.dialog.shown();
        assert_eq!(shown[0].quick_unlock, None, "(expired): expected no button");
        assert_eq!(
            shown[0].quick_unlock_notice.as_deref(),
            Some("Quick unlock turned off after 14 days. Turn it on again once unlocked.")
        );
        assert_eq!(provider.derives(), 0, "(Touch ID prompts): expected none, it was expired");
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn a_key_dialog_offers_touch_id_only_once_the_password_was_typed_after_a_restart() {
        let (running, provider) = touch_id_key_daemon(
            "touch-id-sign-restart",
            "quick_unlock_after_restart = false\n",
            KeyPolicy::vault_default(),
            &[DialogAnswer::Secret(MASTER_PASSWORD), pressed()],
        );

        assert_signature(&running.sign_with_the_vault_key(), "password after a start");
        assert_eq!(
            running.dialog.shown()[0].quick_unlock,
            None,
            "(first dialog): expected no button"
        );
        assert_eq!(provider.derives(), 0, "(Touch ID prompts before the password): expected none");

        running.call(&Request::VaultLock);
        assert_signature(&running.sign_with_the_vault_key(), "Touch ID after the password");
        let shown = running.dialog.shown();
        assert_eq!(
            shown.get(1).and_then(|request| request.quick_unlock.as_ref()).map(|check| check.mode),
            Some(prompt::QuickUnlockMode::UnlockInDaemon),
            "(second dialog): expected the button | received: {shown:?}"
        );
        assert_eq!(provider.derives(), 1, "(Touch ID prompts after the password): expected one");
    }

    #[test]
    fn a_touch_id_answered_after_a_lock_in_a_key_dialog_is_thrown_away() {
        let (running, provider) = touch_id_key_daemon(
            "touch-id-sign-lock",
            "",
            KeyPolicy::vault_default(),
            &[pressed(), DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        let service = Arc::clone(&running.daemon.state().default_vault().unwrap().service);
        running.dialog.while_open(move || {
            // Locked already: the lock request counts all the same.
            service.lock("user");
        });

        // The password typed after it still unlocks, as in `chaveiro vault unlock`.
        assert_signature(&running.sign_with_the_vault_key(), "password after the lock");

        assert_eq!(provider.derives(), 1, "(Touch ID prompts): expected the one the press asked");
        assert_eq!(
            running.dialog.refusals(),
            [prompt::Rejection::VaultChangedDuringTouchId.english()],
            "(line over the password field): expected the vault changed"
        );
        let audit = running.audit();
        let unlocks = lines_of(&audit, "unlock");
        assert!(
            unlocks.len() == 1
                && unlocks[0].contains(r#""outcome":"failed""#)
                && unlocks[0].contains(r#""reason":"superseded""#),
            "(unlock record): expected the thrown-away quick unlock | received: {audit:?}"
        );
    }

    #[test]
    fn a_dialog_that_cannot_show_the_touch_id_button_gets_the_password_field_alone() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        provider.enrol(&crate::vault::tests::FAKE_CHALLENGE, &ProviderContext::default()).unwrap();
        // It shows the line about quick unlock, as a Windows prompter would, but knows no
        // button of a check the daemon runs: sending it one would refuse the request.
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)])
            .showing_the_quick_unlock_notice();
        let account = account_with_key(KeyPolicy::vault_default()).with_quick_unlock();
        let running = QuickDaemon::start_in_the_daemon_with_dialog(
            "touch-id-sign-other-prompter",
            "",
            account,
            dialog,
            &provider,
        );

        assert_signature(&running.sign_with_the_vault_key(), "password");

        let shown = running.dialog.shown();
        assert_eq!(
            (shown[0].quick_unlock.as_ref(), shown[0].quick_unlock_notice.as_ref()),
            (None, None),
            "(prompter without the button): expected the password dialog alone"
        );
        assert_eq!(provider.derives(), 0, "(Touch ID prompts): expected none");
        assert!(
            lines_of(&running.audit(), "sign")[0].contains(r#""approval":"master-password""#),
            "(sign record): expected the password to approve"
        );
    }

    #[test]
    fn a_button_pressed_for_a_check_the_dialog_runs_unlocks_nothing() {
        // Windows Hello's dialog answers with a signature. A press is no signature.
        let account = account_with_key(KeyPolicy::vault_default()).with_quick_unlock();
        let answers = [DialogAnswer::Check(prompt::QuickUnlockAnswer::Pressed)];
        let running = QuickDaemon::start("quick-unlock-sign-pressed", "", account, &answers);

        let reply = running.sign_with_the_vault_key();

        assert_eq!(reply, [5], "(a press for Windows Hello): expected SSH_AGENT_FAILURE 5");
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Locked);
        assert_eq!(
            running.dialog.refusals().len(),
            1,
            "(line over the password field): expected the press refused once"
        );
    }

    fn signed() -> prompt::QuickUnlockAnswer {
        prompt::QuickUnlockAnswer::Signed {
            signature: prompt::Secret::new(STANDARD.encode([5_u8; 256])),
        }
    }

    #[test]
    fn an_unlock_offers_windows_hello_and_its_signature_unlocks_without_the_password() {
        let account = FakeVaultAccount::locked().with_quick_unlock();
        let running =
            QuickDaemon::start("quick-unlock", "", account, &[DialogAnswer::Check(signed())]);
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);

        let shown = running.dialog.shown();
        let check = shown[0].quick_unlock.as_ref().expect("(unlock dialog): expected a check");
        assert_eq!(check.mode, prompt::QuickUnlockMode::Unlock);
        assert_eq!(check.credential, running.credential());
        // A sandbox's key is the sandbox's own: the namespace its directories give it.
        assert!(
            check.credential.starts_with(&format!(
                "{}-quick-unlock-",
                running.sandbox.options.paths.credential_namespace
            )) && check.credential
                != chaveiro_core::quick_unlock::credential_name(
                    chaveiro_core::quick_unlock::LEGACY_NAMESPACE,
                    crate::vault::tests::FAKE_CREDENTIAL_ID
                ),
            "(sandbox credential): expected a name outside the real install's | received: {}",
            check.credential
        );
        assert_eq!(check.challenge, STANDARD.encode(crate::vault::tests::FAKE_CHALLENGE));
        let audit = running.audit();
        assert_eq!(audit.len(), 1, "(audit): expected one record | received: {audit:?}");
        assert!(audit[0].contains(r#""approval":"quick-unlock""#), "received: {}", audit[0]);
    }

    #[test]
    fn a_cancelled_check_falls_back_to_the_password_with_one_line_and_no_wrong_attempt() {
        let account = FakeVaultAccount::locked().with_quick_unlock();
        let answers = [
            DialogAnswer::Check(prompt::QuickUnlockAnswer::Cancelled),
            DialogAnswer::Secret("wrong"),
            DialogAnswer::Secret("wrong"),
            DialogAnswer::Secret(MASTER_PASSWORD),
        ];
        let running = QuickDaemon::start("quick-unlock-cancelled", "", account, &answers);
        // A cancelled check is not one of the three tries: two wrong passwords still leave
        // the third.
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);
        let audit = running.audit();
        assert!(
            audit[0].contains(r#""outcome":"denied""#) && audit[0].contains("cancelled"),
            "(first record): expected the cancelled check | received: {}",
            audit[0]
        );
        assert!(
            audit.last().unwrap().contains(r#""approval":"master-password""#),
            "(last record): expected the password unlock | received: {audit:?}"
        );
    }

    #[test]
    fn a_gone_credential_turns_quick_unlock_off_and_the_password_still_unlocks() {
        let account = FakeVaultAccount::locked().with_quick_unlock();
        let gone = prompt::QuickUnlockAnswer::CredentialGone { reason: "reset".into() };
        let answers = [DialogAnswer::Check(gone), DialogAnswer::Secret(MASTER_PASSWORD)];
        let running = QuickDaemon::start("quick-unlock-gone", "", account, &answers);
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        let held = running.quick_unlock(&Request::VaultQuickUnlockStatus);
        assert!(!held.enabled, "(quick unlock after a gone credential): expected off");
    }

    #[test]
    fn a_touch_id_unlock_is_asked_by_the_daemon_and_shows_no_dialog() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-unlock",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[],
            &provider,
            true,
        );
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        assert_eq!(running.vault_state(), chaveiro_proto::VaultState::Unlocked);
        assert_eq!(provider.derives(), 1, "(Touch ID prompts): expected one");
        assert!(
            running.dialog.shown().is_empty(),
            "(dialogs): expected none | received: {:?}",
            running.dialog.shown()
        );
        let audit = running.audit();
        assert!(
            audit.len() == 1
                && audit[0].contains(r#""action":"unlock""#)
                && audit[0].contains(r#""approval":"quick-unlock""#),
            "(audit): expected one quick unlock record | received: {audit:?}"
        );
    }

    #[test]
    fn a_cancelled_touch_id_prompt_falls_back_to_the_password_with_one_line() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-cancelled",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            true,
        );
        provider.fail_next_derive(ProviderError::Cancelled);
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected the password dialog | received: {shown:?}");
        assert_eq!(shown[0].quick_unlock, None, "(dialog): expected no check to run");
        assert_eq!(shown[0].quick_unlock_notice.as_deref(), Some("Touch ID was cancelled."));
        // Cancelled, not turned off: the next unlock asks Touch ID again.
        assert!(running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn a_key_touch_id_no_longer_opens_turns_quick_unlock_off_and_says_so() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-invalidated",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            true,
        );
        provider.lose_credential();
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        let shown = running.dialog.shown();
        assert_eq!(
            shown[0].quick_unlock_notice.as_deref(),
            Some(prompt::Rejection::TouchIdTurnedOff.english()),
            "(dialog): expected the line that a new fingerprint turned it off"
        );
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn touch_id_waits_for_the_password_after_a_restart_when_the_configuration_wants_it() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-restart",
            "quick_unlock_after_restart = false\n",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            true,
        );
        running.call(&Request::VaultUnlock);
        assert_eq!(provider.derives(), 0, "(Touch ID prompts before the password): expected none");
        running.call(&Request::VaultLock);
        running.call(&Request::VaultUnlock);
        assert_eq!(provider.derives(), 1, "(Touch ID prompts after the password): expected one");
        assert_eq!(running.dialog.shown().len(), 1, "(dialogs): expected the first unlock's only");
    }

    #[test]
    fn an_expired_touch_id_quick_unlock_tells_the_password_dialog_why() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-expired",
            "",
            FakeVaultAccount::locked().with_expired_quick_unlock(14 * 24 * 3600),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            true,
        );
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        assert_eq!(provider.derives(), 0, "(Touch ID prompts): expected none, it was expired");
        assert_eq!(
            running.dialog.shown()[0].quick_unlock_notice.as_deref(),
            Some("Quick unlock turned off after 14 days. Turn it on again once unlocked.")
        );
    }

    #[test]
    fn turning_on_with_touch_id_takes_the_password_in_the_dialog_and_touch_id_in_the_daemon() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-enable",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            // A wrong password first: Touch ID is asked only for a right one.
            &[DialogAnswer::Secret("wrong"), DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            false,
        );
        let held = running.quick_unlock(&Request::VaultQuickUnlockEnable);
        assert!(held.enabled, "(after enable): expected on | received: {held:?}");
        assert_eq!(provider.enrols(), 1, "(Touch ID enrolments): expected one, after the password");
        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one, answered twice");
        assert_eq!(shown[0].quick_unlock, None, "(dialog): expected no check to run");
        assert!(
            held.warning[0].contains("fingerprint enrolled on this Mac")
                && held.warning.iter().all(|line| !line.contains("Windows")),
            "(warning): expected the Touch ID words | received: {:?}",
            held.warning
        );
        assert_eq!(
            held.unavailable, None,
            "(status): expected Touch ID usable without a dialog check"
        );
    }

    #[test]
    fn turning_on_with_the_login_password_setting_says_so_and_makes_the_key_accordingly() {
        for (setting, on) in [("", false), ("quick_unlock_login_password = true\n", true)] {
            let provider = Arc::new(FakeQuickUnlockProvider::new());
            let running = QuickDaemon::start_in_the_daemon(
                // One daemon per value: a name of its own keeps the first one's pipe free.
                &format!("touch-id-enable-login-password-{on}"),
                setting,
                FakeVaultAccount::locked().already_unlocked(),
                &[DialogAnswer::Secret(MASTER_PASSWORD)],
                &provider,
                false,
            );
            let before = running.quick_unlock(&Request::VaultQuickUnlockStatus);
            assert_eq!(
                (before.login_password, before.key_login_password),
                (on, None),
                "(status before turning it on, setting {on}): expected the setting and no key"
            );
            assert_eq!(
                before.warning[0].contains("anyone who knows its login password"),
                on,
                "(warning before turning it on, setting {on}): received {:?}",
                before.warning
            );

            let held = running.quick_unlock(&Request::VaultQuickUnlockEnable);

            assert!(held.enabled, "(after enable, setting {on}): expected on | received: {held:?}");
            assert_eq!(
                provider.enrolled_with_device_password(),
                [on],
                "(key made, setting {on}): expected the context to follow the setting"
            );
            assert_eq!(
                (held.login_password, held.key_login_password),
                (on, Some(on)),
                "(status after, setting {on}): expected the key made as the setting says"
            );
            let shown = running.dialog.shown();
            assert!(
                matches!(
                    shown[0].action,
                    prompt::Action::EnableQuickUnlock { login_password, .. } if login_password == on
                ),
                "(dialog, setting {on}): expected the action to carry the setting | received: {:?}",
                shown[0].action
            );
        }
    }

    /// Regression: the password typed to turn Touch ID on was held in the clear while the
    /// system's sheet was open.
    #[test]
    fn turning_touch_id_on_holds_no_master_password_while_the_sheet_is_open() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Secret(MASTER_PASSWORD)])
            .offering_the_daemon_quick_unlock();
        let running = QuickDaemon::start_over(
            "touch-id-password-held",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            dialog,
            FakeQuickUnlockSystem::in_the_daemon(provider).looking_for(MASTER_PASSWORD),
        );

        let held = following_live_blocks(|| running.quick_unlock(&Request::VaultQuickUnlockEnable));

        assert!(held.enabled, "(quick unlock): expected it on | received: {held:?}");
        assert_eq!(
            running.system.copies_held(),
            [0],
            "(copies of the password held as the sheet opens): expected none"
        );
    }

    #[test]
    fn the_status_says_what_the_key_held_allows_when_the_setting_changed_since() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        // A key made with the login password, under a file that now says no.
        provider
            .enrol(
                &crate::vault::tests::FAKE_CHALLENGE,
                &ProviderContext::default().accepting_device_password(),
            )
            .unwrap();
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-status-stale-key",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[],
            &provider,
            false,
        );
        let held = running.quick_unlock(&Request::VaultQuickUnlockStatus);
        assert_eq!(
            (held.login_password, held.key_login_password),
            (false, Some(true)),
            "(status): expected the setting off and the key as it was made"
        );
        assert!(
            held.warning[0].contains("anyone who knows its login password"),
            "(warning): expected what the key held allows, not what the setting asks | \
             received: {:?}",
            held.warning
        );
    }

    #[test]
    fn a_file_that_asks_for_the_login_password_off_a_mac_is_refused_with_the_reason() {
        let running = QuickDaemon::start(
            "quick-unlock-login-password-off-a-mac",
            "quick_unlock_login_password = true\n",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        let Response::Error(error) = running.call(&Request::VaultQuickUnlockEnable) else {
            panic!("(enable with the login password off a Mac): expected an error");
        };
        assert!(
            error.message.starts_with("(quick_unlock_login_password): expected Touch ID on a Mac")
                && error.message.contains("received: Windows Hello"),
            "(refusal): expected the setting and the mechanism named | received: {}",
            error.message
        );
        assert!(running.dialog.shown().is_empty(), "(refused): expected no dialog");
    }

    #[test]
    fn a_touch_id_that_cannot_enrol_keeps_the_dialog_open_and_forgets_what_it_made() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-enable-unavailable",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Deny],
            &provider,
            false,
        );
        provider.set_unavailable("Touch ID is not set up on this Mac");
        // The right password, whose Touch ID fails: the dialog stays for another try, and
        // the second answer, a denial, ends it.
        assert!(matches!(running.call(&Request::VaultQuickUnlockEnable), Response::Error(_)));
        assert_eq!(provider.enrols(), 0, "(Touch ID enrolments): expected none to succeed");
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
        assert_eq!(
            running.system.forgotten(),
            [running.credential()],
            "(unfinished first enrolment): expected the key it may have made deleted"
        );
    }

    #[test]
    fn turning_it_on_needs_no_dialog_that_runs_a_check_when_the_daemon_asks() {
        let provider = Arc::new(FakeQuickUnlockProvider::new());
        // The dialog runs no check, as the bundled one of a Mac does not.
        let running = QuickDaemon::start_in_the_daemon(
            "touch-id-enable-plain-dialog",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
            &provider,
            false,
        );
        assert!(!running.daemon.state().agent.dialog_runs_quick_unlock());
        assert!(running.quick_unlock(&Request::VaultQuickUnlockEnable).enabled);
    }

    #[test]
    fn no_check_is_offered_where_it_cannot_run_or_is_off() {
        // Off.
        let running = QuickDaemon::start(
            "quick-unlock-off",
            "",
            FakeVaultAccount::locked(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        running.call(&Request::VaultUnlock);
        assert!(running.dialog.shown()[0].quick_unlock.is_none(), "(off): expected no check");

        // A remote desktop session.
        let running = QuickDaemon::start(
            "quick-unlock-remote",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        running.system.refuse("Windows Hello does not work in a remote desktop session");
        running.call(&Request::VaultUnlock);
        assert!(running.dialog.shown()[0].quick_unlock.is_none(), "(remote): expected no check");
        let held = running.quick_unlock(&Request::VaultQuickUnlockStatus);
        assert_eq!(
            held.unavailable.as_deref(),
            Some("Windows Hello does not work in a remote desktop session")
        );

        // After a restart, when the configuration wants the password first.
        let running = QuickDaemon::start(
            "quick-unlock-restart",
            "quick_unlock_after_restart = false\n",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[DialogAnswer::Secret(MASTER_PASSWORD), DialogAnswer::Check(signed())],
        );
        assert!(running.quick_unlock(&Request::VaultQuickUnlockStatus).needs_password_first);
        running.call(&Request::VaultUnlock);
        assert!(running.dialog.shown()[0].quick_unlock.is_none(), "(restart): expected no check");
        running.call(&Request::VaultLock);
        running.call(&Request::VaultUnlock);
        assert!(
            running.dialog.shown()[1].quick_unlock.is_some(),
            "(after the password once): expected the check"
        );
    }

    #[test]
    fn turning_it_on_shows_the_warning_takes_the_password_and_the_signature() {
        let answers = [
            DialogAnswer::SecretWithCheck("wrong", signed()),
            DialogAnswer::SecretWithCheck(MASTER_PASSWORD, prompt::QuickUnlockAnswer::Cancelled),
            DialogAnswer::SecretWithCheck(MASTER_PASSWORD, signed()),
        ];
        let account = FakeVaultAccount::locked().already_unlocked();
        let running = QuickDaemon::start(
            "quick-unlock-enable",
            "quick_unlock_max_age = \"7d\"\n",
            account,
            &answers,
        );
        let held = running.quick_unlock(&Request::VaultQuickUnlockEnable);
        assert!(held.enabled, "(after enable): expected on | received: {held:?}");
        assert_eq!(held.max_age_seconds, 7 * 24 * 3600);
        assert!(held.warning[2].contains("7 days"), "received: {:?}", held.warning);

        let shown = running.dialog.shown();
        assert_eq!(shown.len(), 1, "(dialogs): expected one, answered three times");
        assert_eq!(
            shown[0].action,
            prompt::Action::EnableQuickUnlock {
                max_age_seconds: 7 * 24 * 3600,
                password_after_restart: false,
                login_password: false,
            }
        );
        assert_eq!(
            shown[0].quick_unlock.as_ref().map(|check| check.mode),
            Some(prompt::QuickUnlockMode::Enrol)
        );
        let audit = running.audit();
        let record = audit.last().unwrap();
        assert!(
            record.contains(r#""action":"policy""#)
                && record.contains(QUICK_UNLOCK_ON)
                && record.contains(r#""approval":"master-password""#),
            "(audit): expected the policy record of turning it on | received: {record}"
        );
    }

    #[test]
    fn turning_it_on_needs_an_unlocked_vault_windows_hello_and_the_dialog() {
        let running =
            QuickDaemon::start("quick-unlock-enable-locked", "", FakeVaultAccount::locked(), &[]);
        let Response::Error(error) = running.call(&Request::VaultQuickUnlockEnable) else {
            panic!("(enable while locked): expected an error");
        };
        assert_eq!(error.code, ErrorCode::VaultLocked);

        let running = QuickDaemon::start(
            "quick-unlock-enable-nohello",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[],
        );
        running.system.refuse("Windows Hello is not set up for this account");
        let Response::Error(error) = running.call(&Request::VaultQuickUnlockEnable) else {
            panic!("(enable without Hello): expected an error");
        };
        assert!(
            error.message.contains("received: Windows Hello is not set up for this account"),
            "received: {}",
            error.message
        );
        assert!(running.dialog.shown().is_empty(), "(refused): expected no dialog");
    }

    #[test]
    fn turning_it_off_forgets_the_credential_and_is_recorded_once() {
        let running = QuickDaemon::start(
            "quick-unlock-disable",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[],
        );
        let held = running.quick_unlock(&Request::VaultQuickUnlockDisable);
        assert!(!held.enabled);
        assert_eq!(running.system.forgotten(), [running.credential()]);
        // Off already: nothing more to record.
        running.quick_unlock(&Request::VaultQuickUnlockDisable);
        let off: Vec<_> =
            running.audit().into_iter().filter(|line| line.contains(QUICK_UNLOCK_OFF)).collect();
        assert_eq!(off.len(), 1, "(audit): expected one record | received: {off:?}");
    }

    #[test]
    fn a_vault_locked_while_turning_quick_unlock_on_stays_locked() {
        let running = QuickDaemon::start(
            "quick-unlock-enable-lock",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::SecretWithCheck(MASTER_PASSWORD, signed())],
        );
        let service = Arc::clone(&running.daemon.state().default_vault().unwrap().service);
        running.dialog.while_open(move || {
            service.lock("user");
        });

        let Response::Error(error) = running.call(&Request::VaultQuickUnlockEnable) else {
            panic!("(enable, locked while open): expected an error");
        };
        assert!(
            error.message.contains(ENROLMENT_ON_A_LOCKED_VAULT),
            "(enable, locked while open): expected the locked line | received: {}",
            error.message
        );
        assert_eq!(
            running.vault_state(),
            chaveiro_proto::VaultState::Locked,
            "(typed password): expected it not to unlock the vault"
        );
        assert!(
            !running.audit().iter().any(|line| line.contains(r#""action":"unlock""#)),
            "(audit): expected no unlock record | received: {:?}",
            running.audit()
        );
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
        assert_eq!(
            running.system.forgotten(),
            [running.credential()],
            "(unfinished first enrolment): expected the key it may have made deleted"
        );
    }

    #[test]
    fn an_enrolment_that_does_not_finish_deletes_only_a_key_nothing_uses() {
        // Off before: the dialog's key serves nothing.
        let running = QuickDaemon::start(
            "quick-unlock-enable-deny",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::Deny],
        );
        assert!(matches!(running.call(&Request::VaultQuickUnlockEnable), Response::Error(_)));
        assert_eq!(running.system.forgotten(), [running.credential()], "(off before)");

        // On before: the dialog reused the key the envelope opens with, which stays.
        let running = QuickDaemon::start(
            "quick-unlock-enable-again-deny",
            "",
            FakeVaultAccount::locked().already_unlocked().with_quick_unlock(),
            &[DialogAnswer::Deny],
        );
        assert!(matches!(running.call(&Request::VaultQuickUnlockEnable), Response::Error(_)));
        assert_eq!(running.system.forgotten(), Vec::<String>::new(), "(on before)");
    }

    /// Regression: whether quick unlock was off was read before the wait for the turn, so a
    /// second request that was then denied deleted the key the first one had just made.
    #[test]
    fn an_enrolment_denied_after_it_waited_for_another_keeps_the_others_key() {
        let running = QuickDaemon::start(
            "quick-unlock-enable-twice",
            "",
            FakeVaultAccount::locked().already_unlocked(),
            &[DialogAnswer::Deny],
        );
        let state = running.daemon.state();
        let vault = state.default_vault().unwrap();
        // The first request, with its dialog open: it holds the turn.
        let mut first = vault.service.start_enable_quick_unlock().unwrap();

        let second = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let requester = Requester::default();
                enable_quick_unlock(state, &client_caller(&requester))
            });
            std::thread::sleep(Duration::from_millis(200));
            first
                .finish(
                    Zeroizing::new(MASTER_PASSWORD.to_owned()),
                    &FakeQuickUnlockProvider::new(),
                    &ProviderContext::default(),
                )
                .unwrap();
            drop(first);
            waiting.join().unwrap()
        });

        assert!(second.is_err(), "(second request): expected it denied | received: {second:?}");
        assert_eq!(
            running.system.forgotten(),
            Vec::<String>::new(),
            "(second request denied): expected the first one's key kept"
        );
        assert!(running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);
    }

    #[test]
    fn an_expired_quick_unlock_tells_the_unlock_dialog_why_it_is_gone() {
        let running = QuickDaemon::start(
            "quick-unlock-expired",
            "",
            FakeVaultAccount::locked().with_expired_quick_unlock(14 * 24 * 3600),
            &[DialogAnswer::Secret(MASTER_PASSWORD)],
        );
        assert!(matches!(running.call(&Request::VaultUnlock), Response::Vault(_)));
        let shown = running.dialog.shown();
        assert_eq!(shown[0].quick_unlock, None, "(expired): expected no check");
        assert_eq!(
            shown[0].quick_unlock_notice.as_deref(),
            Some("Quick unlock turned off after 14 days. Turn it on again once unlocked.")
        );
        assert!(!running.quick_unlock(&Request::VaultQuickUnlockStatus).enabled);

        // Said once: the next unlock has nothing to explain.
        running.call(&Request::VaultLock);
        running.call(&Request::VaultUnlock);
        assert_eq!(running.dialog.shown()[1].quick_unlock_notice, None, "(next unlock)");
    }

    #[test]
    fn an_unlock_waiting_for_another_quick_unlock_gives_up_when_its_client_hangs_up() {
        let running = QuickDaemon::start(
            "quick-unlock-second",
            "",
            FakeVaultAccount::locked().with_quick_unlock(),
            &[],
        );
        let state = running.daemon.state();
        let vault = state.default_vault().unwrap();
        // Another unlock's dialog is open and holds the turn.
        let first = vault.service.start_quick_unlock(&QuickUnlockLimits::default()).unwrap();
        assert!(first.is_some(), "(setup): expected the first quick unlock started");

        // The client is there the first two times the wait asks, and gone the third.
        let asked = std::cell::Cell::new(0);
        let offer = quick_unlock_offer(state, vault, &|| {
            asked.set(asked.get() + 1);
            asked.get() == 3
        });
        assert!(offer.check.is_none(), "(client gone): expected no check offered");
        assert_eq!(asked.get(), 3, "(times the wait asked): expected it to end once told");
        drop(first);
    }
}
