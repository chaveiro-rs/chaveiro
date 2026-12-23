// SPDX-License-Identifier: GPL-3.0-or-later

//! Logging in to the vault's account: the master password in one dialog, and the code of
//! the second step in another when the server asks for one.
//!
//! Neither travels over the control channel. The client names the account; everything
//! that proves who the user is goes from the dialog to the server.
//!
//! A login with a personal API key is the exception: the client sends the key, which
//! stands in for the email and the second step, and the dialog asks only for the master
//! password that decrypts the vault.

use std::cell::Cell;
use std::sync::PoisonError;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultStatus};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use zeroize::Zeroizing;

use super::commands::{
    audit_outcome_of, not_answered, not_for_this_vault, open_vault, record_lock_applied_by_login,
    status_of, vault_event,
};
use super::{ApiKey, CodeRequest, LoginCode, LoginError, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// The account to log in to: the one the client named, else the one of the configuration,
/// else the one this device holds. A device that holds another account keeps it until a
/// logout: a login replaces the offline copy, and that should not happen by a typo.
fn account_to_log_in(
    state: &DaemonState,
    vault: &OpenVault,
    requested: Option<&str>,
) -> Result<String, ControlError> {
    let held = match vault.service.state() {
        VaultState::LoggedOut { .. } => None,
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => Some(email),
    };
    let requested = requested.map(str::trim).filter(|email| !email.is_empty());
    let wanted =
        requested.map(str::to_owned).or_else(|| state.vault_email(&vault.name)).or(held.clone());
    let Some(wanted) = wanted else {
        return Err(ControlError::new(
            ErrorCode::Malformed,
            "(vault login): expected the account's email, in the request or as `email` in \
             [vault] | received: neither",
        ));
    };
    // One account in two vaults would share its server session, and its Windows Hello
    // key, which is named after the account: replacing it for one vault breaks the other's
    // quick unlock, and a logout of one deletes the other's.
    let holder = state.vaults().iter().find(|other| {
        !std::ptr::eq(*other, vault)
            && other.kind == vault.kind
            && other.source == vault.source
            && held_account(other).is_some_and(|email| email.eq_ignore_ascii_case(&wanted))
    });
    if let Some(holder) = holder {
        return Err(ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault login): expected an account no other vault holds | received: {wanted} \
                 on {}, which the vault {:?} holds; use that vault, or log it out first",
                vault.source, holder.name
            ),
        ));
    }
    match held {
        Some(held) if !held.eq_ignore_ascii_case(&wanted) => Err(ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault login): expected {held}, the account on this device | received: \
                 {wanted}; log out first to change accounts"
            ),
        )),
        _ => Ok(wanted),
    }
}

fn code_source(request: &CodeRequest) -> prompt::CodeSource {
    match request {
        CodeRequest::Authenticator => prompt::CodeSource::Authenticator,
        CodeRequest::Email { address } => prompt::CodeSource::Email { address: address.clone() },
        CodeRequest::NewDevice => prompt::CodeSource::NewDevice,
        CodeRequest::YubiKey => prompt::CodeSource::YubiKey,
    }
}

/// The text a dialog answered with, without the blanks a code is often typed or pasted
/// with.
fn typed(response: &prompt::PromptResponse, compact: bool) -> Zeroizing<String> {
    let text = response.secret.as_ref().map_or("", prompt::Secret::expose);
    Zeroizing::new(if compact {
        text.chars().filter(|character| !character.is_whitespace()).collect()
    } else {
        text.to_owned()
    })
}

/// How one login ended, for the answer and the audit log.
struct Ended {
    outcome: QuestionOutcome,
    /// What the dialog that ended it was asking for.
    wanted: &'static str,
    /// How the user proved who they are, when they did.
    approval: &'static str,
    /// The server offered key derivation settings the login refused.
    kdf_changed: bool,
}

/// Records how the login of `email` ended and answers it.
fn finish_login(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    email: &str,
    ended: Ended,
) -> Result<VaultStatus, ControlError> {
    let accepted = ended.outcome == QuestionOutcome::Accepted;
    if ended.outcome.is_worth_recording() {
        state.audit.record(AuditEvent {
            reason: ended.outcome.audit_reason().map(str::to_owned),
            approval: accepted.then(|| ended.approval.to_owned()),
            ..vault_event(AuditAction::Login, audit_outcome_of(&ended.outcome), email, caller)
        });
    }
    record_lock_applied_by_login(state, vault);
    // A login that failed late may have replaced what the device holds all the same.
    state.rebuild_keys();
    if accepted {
        return Ok(status_of(state, vault));
    }
    let asker = state.agent.prompter_with(caller.terminal);
    let mut error = not_answered("vault login", ended.wanted, ended.outcome, asker);
    if ended.kdf_changed {
        error.code = ErrorCode::KdfChanged;
    }
    Err(error)
}

/// Runs the dialogs of one login against the server.
fn converse(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    email: &str,
    accept_kdf_change: bool,
) -> Ended {
    let ask = |ask: prompt::Ask,
               code_source: Option<prompt::CodeSource>,
               judge: &mut dyn FnMut(&prompt::PromptResponse) -> Judgement| {
        let question = Question {
            burst_seconds: None,
            ask,
            subject: vault.dialog_subject(email),
            action: prompt::Action::Login,
            origin: prompt::Origin::Local,
            process: caller.requester.process.clone(),
            asker: caller.asker(),
            code_source,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: state.vault_name_for_dialog(vault),
            unapproved_source: vault.service.unapproved_source(),
        };
        state.agent.ask_question(question, caller.terminal, caller.hung_up, judge)
    };
    let kdf_changed = Cell::new(false);
    // What any step can end with, whatever it asked for.
    let stop = |error: LoginError| {
        kdf_changed.set(matches!(error, LoginError::KdfChanged(_)));
        Judgement::Stop(error.to_string())
    };

    // The password is needed again with the code, so it outlives its dialog.
    let mut password = Zeroizing::new(String::new());
    let mut second_step: Option<CodeRequest> = None;
    let outcome = ask(prompt::Ask::MasterPassword, None, &mut |response| {
        let attempt = typed(response, false);
        match vault.service.login(email, &attempt, None, accept_kdf_change) {
            Ok(()) => Judgement::Accept,
            Err(LoginError::CodeRequired(request)) => {
                password = attempt;
                second_step = Some(request);
                Judgement::Accept
            }
            Err(LoginError::WrongCredentials) => {
                Judgement::Wrong(prompt::Rejection::WrongLoginSecret.into())
            }
            Err(error) => stop(error),
        }
    });
    let Some(request) = second_step.filter(|_| outcome == QuestionOutcome::Accepted) else {
        return Ended {
            outcome,
            wanted: "the master password",
            approval: "master-password",
            kdf_changed: kdf_changed.get(),
        };
    };

    if matches!(request, CodeRequest::Email { .. })
        && let Err(error) = vault.service.send_login_email(email, &password, accept_kdf_change)
    {
        return Ended {
            outcome: QuestionOutcome::Stopped(error.to_string()),
            wanted: "the emailed code",
            approval: "master-password",
            kdf_changed: kdf_changed.get(),
        };
    }
    let outcome = ask(prompt::Ask::Code, Some(code_source(&request)), &mut |response| {
        let code = LoginCode { request: request.clone(), code: typed(response, true).to_string() };
        match vault.service.login(email, &password, Some(&code), accept_kdf_change) {
            Ok(()) => Judgement::Accept,
            Err(LoginError::WrongCode) => {
                Judgement::Wrong(prompt::Rejection::CodeNotAccepted.into())
            }
            Err(LoginError::CodeRequired(_)) => Judgement::Stop(
                "(login): expected the server to accept the code | received: a request for \
                 another one"
                    .to_owned(),
            ),
            Err(error) => stop(error),
        }
    });
    Ended {
        outcome,
        wanted: "the code",
        approval: "master-password+code",
        kdf_changed: kdf_changed.get(),
    }
}

/// Answers `vault-login`: asks the user for the master password, and for the code when
/// the server wants one, and logs in with them.
pub(crate) fn login(
    state: &DaemonState,
    caller: &Caller<'_>,
    email: Option<&str>,
    accept_kdf_change: bool,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().login {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::LogIn));
    }
    // See `DaemonState::vault_login`.
    let _one_login = state.vault_login.lock().unwrap_or_else(PoisonError::into_inner);
    let email = account_to_log_in(state, vault, email)?;
    // A session the server still honours needs no new login; the dialogs would only
    // repeat what the device already has.
    if matches!(
        vault.service.state(),
        VaultState::Locked { login_required: false, .. }
            | VaultState::Unlocked { login_required: false, .. }
    ) {
        return Ok(status_of(state, vault));
    }

    let ended = converse(state, vault, caller, &email, accept_kdf_change);
    finish_login(state, vault, caller, &email, ended)
}

/// What the audit log names as the approval of an API key login: the key proved who the
/// user is to the server, the master password to the vault.
const API_KEY_APPROVAL: &str = "api-key+master-password";

/// Answers `vault-login-api-key`: sends the key, then asks the user for the master
/// password, which unlocks what the key downloaded.
///
/// The key is checked for shape and taken by the server before anything is asked, so a
/// wrong key never costs the user their password. Neither half of the key reaches an
/// error, a log line or the audit log; the record names the account the server says the
/// key belongs to.
pub(crate) fn login_with_api_key(
    state: &DaemonState,
    caller: &Caller<'_>,
    client_id: &str,
    client_secret: &str,
    accept_kdf_change: bool,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().login {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::LogIn));
    }
    let key = ApiKey::new(client_id, client_secret)
        .map_err(|error| ControlError::new(ErrorCode::Malformed, error.to_string()))?;
    // See `DaemonState::vault_login`.
    let _one_login = state.vault_login.lock().unwrap_or_else(PoisonError::into_inner);
    if matches!(
        vault.service.state(),
        VaultState::Locked { login_required: false, .. }
            | VaultState::Unlocked { login_required: false, .. }
    ) {
        return Ok(status_of(state, vault));
    }
    // The key goes to the server before any dialog could warn (#301), so a source no
    // approved configuration names gets no key at all.
    if let Some(unapproved) = vault.service.unapproved_source() {
        let account =
            held_account(vault).or_else(|| state.vault_email(&vault.name)).unwrap_or_default();
        state.audit.record(AuditEvent {
            reason: Some(crate::daemon::UNAPPROVED_SOURCE_REASON.to_owned()),
            subject: Some(account).filter(|account| !account.is_empty()),
            purpose: Some(if unapproved.unverified {
                format!(
                    "API key login refused: the configuration file names {}, but the agent has \
                     not yet checked that you approved it",
                    unapproved.source
                )
            } else {
                format!(
                    "API key login refused: no configuration you approved names {}",
                    unapproved.source
                )
            }),
            ..vault_event(AuditAction::Login, AuditOutcome::Refused, "", caller)
        });
        return Err(ControlError::new(
            ErrorCode::NotApproved,
            if unapproved.unverified {
                format!(
                    "(vault login): expected a vault source the agent checked you approved | \
                     received: {}, which the configuration file names, but the agent has not \
                     yet checked that you approved it, and a program could have written it. \
                     Run `chaveiro reload` to approve the file, then log in again.",
                    unapproved.source
                )
            } else {
                format!(
                    "(vault login): expected a vault source a configuration you approved names \
                     | received: {}. Run `chaveiro reload` to approve the file if you made the \
                     change, then log in again.",
                    unapproved.source
                )
            },
        )
        .with_reason(crate::daemon::UNAPPROVED_SOURCE_REASON));
    }

    let pending = match vault.service.start_api_key_login(key) {
        Ok(pending) => pending,
        Err(error) => {
            let (message, reason) = match error {
                LoginError::WrongCredentials => (
                    "(vault login): expected an API key the server accepts | received: a \
                     refusal; check client_id and client_secret, or get the key again from \
                     the web vault"
                        .to_owned(),
                    "api-key-refused",
                ),
                other => (format!("(vault login): {other}"), "unavailable"),
            };
            // Before the server names the account, the record names the one the device
            // knows of, if any: never the key.
            let account =
                held_account(vault).or_else(|| state.vault_email(&vault.name)).unwrap_or_default();
            state.audit.record(AuditEvent {
                reason: Some(reason.to_owned()),
                subject: Some(account).filter(|account| !account.is_empty()),
                ..vault_event(AuditAction::Login, AuditOutcome::Failed, "", caller)
            });
            return Err(ControlError::new(ErrorCode::Failed, message).with_reason(reason));
        }
    };
    // A device that holds another account keeps it until a logout.
    let email = account_to_log_in(state, vault, Some(pending.email()))?;

    let kdf_changed = Cell::new(false);
    let question = Question {
        burst_seconds: None,
        ask: prompt::Ask::MasterPassword,
        subject: vault.dialog_subject(&email),
        action: prompt::Action::Login,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(vault),
        unapproved_source: vault.service.unapproved_source(),
    };
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let attempt = typed(response, false);
            match vault.service.finish_api_key_login(&pending, &attempt, accept_kdf_change) {
                Ok(()) => Judgement::Accept,
                Err(LoginError::WrongCredentials) => {
                    Judgement::Wrong(prompt::Rejection::WrongMasterPassword.into())
                }
                Err(error) => {
                    kdf_changed.set(matches!(error, LoginError::KdfChanged(_)));
                    Judgement::Stop(error.to_string())
                }
            }
        });
    let ended = Ended {
        outcome,
        wanted: "the master password",
        approval: API_KEY_APPROVAL,
        kdf_changed: kdf_changed.get(),
    };
    finish_login(state, vault, caller, &email, ended)
}

/// The account the device holds, if any.
fn held_account(vault: &OpenVault) -> Option<String> {
    match vault.service.state() {
        VaultState::LoggedOut { .. } => None,
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => Some(email),
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_ssh::agent::Requester;

    use super::*;
    use crate::daemon::tests::{Sandbox, VAULT_SECTION, start_with_vault};
    use crate::test_support::client_caller;
    use crate::vault::tests::FakeVaultAccount;

    fn response(secret: Option<&str>) -> prompt::PromptResponse {
        prompt::PromptResponse {
            id: "1".into(),
            decision: prompt::Decision::Approve,
            secret: secret.map(|secret| prompt::Secret::new(secret.to_owned())),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        }
    }

    #[test]
    fn a_refused_login_is_recorded_for_its_account_and_keeps_why_it_stopped() {
        let sandbox = Sandbox::new("login-finish", VAULT_SECTION);
        let daemon = start_with_vault(&sandbox, "deny", FakeVaultAccount::logged_out());
        let state = daemon.state();
        let vault = state.vault_for(None).unwrap();
        let requester = Requester::default();
        let caller = client_caller(&requester);
        let ended = Ended {
            outcome: QuestionOutcome::Denied,
            wanted: "the code",
            approval: "master-password+code",
            kdf_changed: true,
        };

        let error = finish_login(state, vault, &caller, "ana@example.com", ended).unwrap_err();

        assert_eq!(error.code, ErrorCode::KdfChanged, "received: {error}");
        let audit = std::fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        assert!(
            audit.contains(r#""action":"login","outcome":"denied""#)
                && audit.contains("ana@example.com")
                && !audit.contains("master-password+code"),
            "(audit): expected a denied login with no approval | received: {audit}"
        );
    }

    #[test]
    fn a_login_withdrawn_over_an_open_vault_leaves_it_open() {
        let sandbox = Sandbox::new("login-over-open", VAULT_SECTION);
        let account = FakeVaultAccount::locked().already_unlocked().with_login_required();
        let daemon = start_with_vault(&sandbox, "deny", account);
        let state = daemon.state();
        let requester = Requester::default();
        let caller = client_caller(&requester);

        let error = login(state, &caller, None, false).unwrap_err();

        assert_eq!(error.code, ErrorCode::NotApproved, "received: {error}");
        let after = state.vault_for(None).unwrap().service.state();
        assert_eq!(
            after,
            VaultState::Unlocked { email: "ana@example.com".into(), login_required: true },
            "(vault after a cancelled login): expected it as it was | received: {after:?}"
        );
    }

    #[test]
    fn a_code_loses_its_blanks_and_a_password_keeps_them() {
        assert_eq!(typed(&response(Some(" 246 813\t")), true).as_str(), "246813");
        assert_eq!(typed(&response(Some(" open sesame ")), false).as_str(), " open sesame ");
        assert_eq!(typed(&response(None), true).as_str(), "");
    }

    #[test]
    fn a_code_request_tells_the_dialog_where_the_code_is() {
        assert_eq!(code_source(&CodeRequest::Authenticator), prompt::CodeSource::Authenticator);
        assert_eq!(code_source(&CodeRequest::NewDevice), prompt::CodeSource::NewDevice);
        assert_eq!(code_source(&CodeRequest::YubiKey), prompt::CodeSource::YubiKey);
        let address = Some("a***@example.com".to_owned());
        assert_eq!(
            code_source(&CodeRequest::Email { address: address.clone() }),
            prompt::CodeSource::Email { address }
        );
    }
}
