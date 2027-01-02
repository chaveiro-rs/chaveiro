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
//!
//! Single sign-on proves who the user is in their browser, which comes back to a
//! listener on loopback ([`sso_callback`]); the dialogs ask for the second step, when
//! the server wants one, and for the master password.
//!
//! [`sso_callback`]: crate::vault::sso_callback

use std::cell::{Cell, RefCell};
use std::sync::{Arc, PoisonError, mpsc};
use std::thread;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_platform::web_address::WebAddress;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, VaultStatus, sso_required_reason};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use zeroize::Zeroizing;

use super::commands::{
    not_answered, not_for_this_vault, open_vault, record_lock_applied_by_login, record_question,
    status_of, vault_event,
};
use super::sso_callback::{CallbackError, CallbackListener};
use super::waiting::WaitingPassword;
use super::{ApiKey, CodeRequest, LoginCode, LoginError, PendingLogin, VaultState};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use chaveiro_core::engine::Prompter;
use chaveiro_ssh::security_key::{AssertionRequest, AuthenticatorError};
use chaveiro_vault::api::SecurityKeyChallenge;
use std::time::Duration;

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
        CodeRequest::SecurityKey(challenge) => {
            prompt::CodeSource::SecurityKey { relying_party: challenge.relying_party().to_owned() }
        }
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
    /// The account has to use single sign-on: the reason that tells a client so.
    sso_required: Option<String>,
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
    record_question(state, &ended.outcome, |outcome| AuditEvent {
        approval: accepted.then(|| ended.approval.to_owned()),
        ..vault_event(AuditAction::Login, outcome, email, caller)
    });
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
    if let Some(reason) = ended.sso_required {
        error = error.with_reason(reason);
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
            code_source,
            ..caller.question(
                ask,
                vault.dialog_subject(email),
                prompt::Action::Login,
                state.vault_name_for_dialog(vault),
                vault.service.unapproved_source(),
            )
        };
        state.agent.ask_question(question, caller.terminal, caller.hung_up, judge)
    };
    let kdf_changed = Cell::new(false);
    // Set while the server's last answer is that the account has to use single sign-on:
    // the refusal, and the reason for the client.
    let sso_refusal: RefCell<Option<(String, String)>> = RefCell::new(None);
    // What any step can end with, whatever it asked for.
    let stop = |error: LoginError| {
        kdf_changed.set(matches!(error, LoginError::KdfChanged(_)));
        if let LoginError::SsoRequired { reason, argument } = error {
            let client_reason = sso_required_reason(argument.as_deref());
            sso_refusal.replace(Some((reason, client_reason)));
            // The dialog stays open so that it can be read; closing it ends the login.
            return Judgement::Retry(prompt::Rejection::SingleSignOnRequired.into());
        }
        Judgement::Stop(error.to_string())
    };
    // A dialog closed on that refusal failed for it, not because the user said no.
    let ended = |outcome, wanted, approval| {
        let refusal = sso_refusal.take().filter(|_| outcome != QuestionOutcome::Accepted);
        let (outcome, sso_required) = match refusal {
            Some((reason, client_reason)) => {
                (QuestionOutcome::Stopped(reason), Some(client_reason))
            }
            None => (outcome, None),
        };
        Ended { outcome, wanted, approval, kdf_changed: kdf_changed.get(), sso_required }
    };

    // The password is needed again with the code, so it outlives its dialog: sealed, as the
    // next one waits for as long as the user takes.
    let mut second_step: Option<(CodeRequest, WaitingPassword)> = None;
    let outcome = ask(prompt::Ask::MasterPassword, None, &mut |response| {
        let attempt = typed(response, false);
        sso_refusal.take();
        match vault.service.login(email, &attempt, None, accept_kdf_change) {
            Ok(()) => Judgement::Accept,
            Err(LoginError::CodeRequired(request)) => match WaitingPassword::seal(&attempt) {
                Ok(password) => {
                    second_step = Some((request, password));
                    Judgement::Accept
                }
                Err(error) => Judgement::Stop(error.to_string()),
            },
            Err(LoginError::WrongCredentials) => {
                Judgement::Wrong(prompt::Rejection::WrongLoginSecret.into())
            }
            Err(error) => stop(error),
        }
    });
    let Some((request, password)) = second_step.filter(|_| outcome == QuestionOutcome::Accepted)
    else {
        return ended(outcome, "the master password", "master-password");
    };

    let typed_password =
        || password.open().map_err(|error| LoginError::Unavailable(error.to_string()));
    let log_in = |code: &LoginCode| {
        sso_refusal.take();
        vault.service.login(email, &typed_password()?, Some(code), accept_kdf_change)
    };

    if let CodeRequest::SecurityKey(challenge) = &request {
        let outcome =
            security_key_step(state, caller, &ask, challenge, &stop, &mut |code| log_in(&code));
        return ended(outcome, "the security key", "master-password+security-key");
    }
    if matches!(request, CodeRequest::Email { .. })
        && let Err(error) = typed_password().and_then(|password| {
            vault.service.send_login_email(email, &password, accept_kdf_change)
        })
    {
        let sso_required = match &error {
            LoginError::SsoRequired { argument, .. } => {
                Some(sso_required_reason(argument.as_deref()))
            }
            _ => None,
        };
        return Ended {
            outcome: QuestionOutcome::Stopped(error.to_string()),
            wanted: "the emailed code",
            approval: "master-password",
            kdf_changed: kdf_changed.get(),
            sso_required,
        };
    }
    let outcome = ask(prompt::Ask::Code, Some(code_source(&request)), &mut |response| {
        let code = LoginCode { request: request.clone(), code: typed(response, true).to_string() };
        match log_in(&code) {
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
    ended(outcome, "the code", "master-password+code")
}

/// How long the user is given to touch the security key of a login.
const SECURITY_KEY_TIMEOUT: Duration = Duration::from_secs(60);

/// The dialog of a login: what it asks, where a code comes from, and the check of the answer.
type AskLogin<'a> = dyn Fn(
        prompt::Ask,
        Option<prompt::CodeSource>,
        &mut dyn FnMut(&prompt::PromptResponse) -> Judgement,
    ) -> QuestionOutcome
    + 'a;

/// The second step of a login with a security key: the dialog says to touch it and names the
/// relying party, and once the user agrees the key signs the server's challenge.
fn security_key_step(
    state: &DaemonState,
    caller: &Caller<'_>,
    ask: &AskLogin<'_>,
    challenge: &SecurityKeyChallenge,
    stop: &dyn Fn(LoginError) -> Judgement,
    log_in: &mut dyn FnMut(LoginCode) -> Result<(), LoginError>,
) -> QuestionOutcome {
    if state.agent.prompter_with(caller.terminal) == Prompter::Terminal {
        return QuestionOutcome::Stopped(
            "(security key): expected a display for the dialog that says to touch it | received: \
             a terminal only; log in from a desktop session, or with an API key"
                .to_owned(),
        );
    }
    let client_data = match challenge.client_data() {
        Ok(client_data) => client_data,
        Err(refusal) => return QuestionOutcome::Stopped(refusal),
    };
    let authenticator = match state.security_key_authenticator() {
        Ok(authenticator) => authenticator,
        Err(reason) => return QuestionOutcome::Stopped(reason),
    };
    let step = CodeRequest::SecurityKey(Box::new(challenge.clone()));
    ask(prompt::Ask::Confirm, Some(code_source(&step)), &mut |_| {
        let Some((first, others)) = challenge.credential_ids().split_first() else {
            return Judgement::Stop(
                "(security key): expected a credential of the account | received: none".to_owned(),
            );
        };
        let request = AssertionRequest {
            application: challenge.relying_party(),
            client_data: &client_data,
            key_handle: first,
            user_presence: true,
            user_verification: false,
            timeout: SECURITY_KEY_TIMEOUT,
        };
        match authenticator.get_assertion_of_any(&request, others, caller.hung_up) {
            Ok((credential_id, assertion)) => {
                let answer = SecurityKeyChallenge::answer(
                    &credential_id,
                    &client_data,
                    &assertion.authenticator_data,
                    &assertion.signature,
                );
                match log_in(LoginCode { request: step.clone(), code: answer }) {
                    Ok(()) => Judgement::Accept,
                    Err(LoginError::CodeRequired(_) | LoginError::WrongCode) => Judgement::Stop(
                        "(login): expected the server to accept the security key | received: a \
                         refusal"
                            .to_owned(),
                    ),
                    Err(error) => stop(error),
                }
            }
            Err(error) => Judgement::Stop(security_key_failure(&error)),
        }
    })
}

/// Why no security key signed the login.
fn security_key_failure(error: &AuthenticatorError) -> String {
    let received = match error {
        AuthenticatorError::NoDevice => "none plugged in".to_owned(),
        AuthenticatorError::CredentialNotFound => {
            "none that is registered with the account".to_owned()
        }
        AuthenticatorError::Cancelled => "a cancelled request".to_owned(),
        AuthenticatorError::TimedOut => "no touch in time".to_owned(),
        other => format!("{other:?}"),
    };
    format!("(security key): expected a touch of a key of the account | received: {received}")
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
    refuse_unapproved_source(state, vault, caller, "API key login")?;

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
            return Err(failed_before_dialog(state, vault, caller, reason, message));
        }
    };
    let approval = API_KEY_APPROVAL;
    unlock_downloaded(state, vault, caller, &pending, accept_kdf_change, approval)
}

/// Asks for the master password that opens what a login downloaded, and records how the
/// login ended.
fn unlock_downloaded(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    pending: &PendingLogin,
    accept_kdf_change: bool,
    approval: &'static str,
) -> Result<VaultStatus, ControlError> {
    // A device that holds another account keeps it until a logout.
    let email = account_to_log_in(state, vault, Some(pending.email()))?;

    let kdf_changed = Cell::new(false);
    let question = caller.question(
        prompt::Ask::MasterPassword,
        vault.dialog_subject(&email),
        prompt::Action::Login,
        state.vault_name_for_dialog(vault),
        vault.service.unapproved_source(),
    );
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let attempt = typed(response, false);
            match vault.service.finish_downloaded_login(pending, &attempt, accept_kdf_change) {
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
        approval,
        kdf_changed: kdf_changed.get(),
        sso_required: None,
    };
    finish_login(state, vault, caller, &email, ended)
}

/// Refuses to send anything to a server no approved configuration names, and records it.
/// `attempted` names the login in the audit log.
fn refuse_unapproved_source(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    attempted: &str,
) -> Result<(), ControlError> {
    let Some(unapproved) = vault.service.unapproved_source() else {
        return Ok(());
    };
    let account = known_account(state, vault);
    state.audit.record(AuditEvent {
        reason: Some(crate::daemon::UNAPPROVED_SOURCE_REASON.to_owned()),
        subject: Some(account).filter(|account| !account.is_empty()),
        purpose: Some(if unapproved.unverified {
            format!(
                "{attempted} refused: the configuration file names {}, but the agent has not \
                 yet checked that you approved it",
                unapproved.source
            )
        } else {
            format!(
                "{attempted} refused: no configuration you approved names {}",
                unapproved.source
            )
        }),
        ..vault_event(AuditAction::Login, AuditOutcome::Refused, "", caller)
    });
    Err(ControlError::new(
        ErrorCode::NotApproved,
        if unapproved.unverified {
            format!(
                "(vault login): expected a vault source the agent checked you approved | \
                 received: {}, which the configuration file names, but the agent has not yet \
                 checked that you approved it, and a program could have written it. Run \
                 `chaveiro reload` to approve the file, then log in again.",
                unapproved.source
            )
        } else {
            format!(
                "(vault login): expected a vault source a configuration you approved names | \
                 received: {}. Run `chaveiro reload` to approve the file if you made the \
                 change, then log in again.",
                unapproved.source
            )
        },
    )
    .with_reason(crate::daemon::UNAPPROVED_SOURCE_REASON))
}

/// The account a record names before the server has: the one the device holds, else the
/// configured one, else none.
fn known_account(state: &DaemonState, vault: &OpenVault) -> String {
    held_account(vault).or_else(|| state.vault_email(&vault.name)).unwrap_or_default()
}

/// Records a login that failed before any dialog of its own, and answers it.
fn failed_before_dialog(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    reason: &'static str,
    message: String,
) -> ControlError {
    // Never the key or the code: only the account the device knows of, if any.
    let account = known_account(state, vault);
    state.audit.record(AuditEvent {
        reason: Some(reason.to_owned()),
        subject: Some(account).filter(|account| !account.is_empty()),
        ..vault_event(AuditAction::Login, AuditOutcome::Failed, "", caller)
    });
    ControlError::new(ErrorCode::Failed, message).with_reason(reason)
}

/// What the audit log names as the approval of a single sign-on: the server took the
/// browser's sign-in, the master password opened the vault.
const SSO_APPROVAL: &str = "sso+master-password";
const SSO_CODE_APPROVAL: &str = "sso+master-password+code";
const SSO_SECURITY_KEY_APPROVAL: &str = "sso+master-password+security-key";

/// Answers `vault-login-sso`: opens the server's sign-in page in the browser, waits for
/// it to come back, asks for the second step when the server wants one, then for the
/// master password.
///
/// The browser's code and the server's tokens reach no error, log line or audit record.
pub(crate) fn login_with_sso(
    state: &DaemonState,
    caller: &Caller<'_>,
    organization: Option<&str>,
    accept_kdf_change: bool,
) -> Result<VaultStatus, ControlError> {
    let vault = open_vault(state, caller)?;
    if !vault.service.capabilities().login {
        return Err(not_for_this_vault(vault, chaveiro_proto::SourceOperation::LogIn));
    }
    // See `DaemonState::vault_login`.
    let _one_login = state.vault_login.lock().unwrap_or_else(PoisonError::into_inner);
    if matches!(
        vault.service.state(),
        VaultState::Locked { login_required: false, .. }
            | VaultState::Unlocked { login_required: false, .. }
    ) {
        return Ok(status_of(state, vault));
    }
    // The browser would be sent to the server of the file.
    refuse_unapproved_source(state, vault, caller, "single sign-on")?;

    let failed = |reason, message| failed_before_dialog(state, vault, caller, reason, message);
    let unavailable =
        |error: &dyn std::fmt::Display| failed("unavailable", format!("(vault login): {error}"));
    let browser = &state.sso_browser;
    let listener = CallbackListener::bind(&browser.ports).map_err(|error| unavailable(&error))?;
    let organization =
        organization.map(str::trim).filter(|text| !text.is_empty()).map(str::to_owned);
    let sign_in = vault
        .service
        .start_sso_login(organization, listener.redirect_uri())
        .map_err(|error| unavailable(&error))?;
    let address = WebAddress::parse(sign_in.authorize_url()).ok_or_else(|| {
        unavailable(&"(sign-in address): expected an https URL | received: something else")
    })?;
    // On its own thread: an opener may return only when the browser closes, and the
    // browser is waiting for this listener by then.
    let (report, opened) = mpsc::channel();
    let opener = Arc::clone(&browser.opener);
    thread::spawn(move || {
        let _ = report.send(opener.open(&address));
    });
    let interrupted = || match opened.try_recv() {
        Ok(Err(error)) => Some(CallbackError::NoBrowser(error)),
        _ => (caller.hung_up)().then_some(CallbackError::Abandoned),
    };
    let code =
        listener.wait(sign_in.state(), browser.time_limit, &interrupted).map_err(|error| {
            let reason = match error {
                CallbackError::Refused(_) => "sso-refused",
                CallbackError::NoBrowser(_) => "browser-unavailable",
                _ => "sso-not-completed",
            };
            failed(reason, format!("(vault login): {error}"))
        })?;

    let request = match vault.service.redeem_sign_in(&*sign_in, &code, None) {
        Ok(pending) => {
            return unlock_downloaded(
                state,
                vault,
                caller,
                &pending,
                accept_kdf_change,
                SSO_APPROVAL,
            );
        }
        Err(LoginError::CodeRequired(
            request @ (CodeRequest::Authenticator
            | CodeRequest::YubiKey
            | CodeRequest::SecurityKey(_)),
        )) => request,
        // The server emails a code only to a password login, or to a client that holds
        // its own session token for it.
        Err(LoginError::CodeRequired(_)) => {
            return Err(failed(
                "second-factor-unsupported",
                "(vault login): expected a second step by authenticator app, YubiKey or security \
                 key | received: one by email, which single sign-on cannot use yet"
                    .to_owned(),
            ));
        }
        Err(error) => return Err(unavailable(&error)),
    };

    let ask = |ask: prompt::Ask,
               code_source: Option<prompt::CodeSource>,
               judge: &mut dyn FnMut(&prompt::PromptResponse) -> Judgement| {
        let question = Question {
            code_source,
            ..caller.question(
                ask,
                vault.dialog_subject(&known_account(state, vault)),
                prompt::Action::Login,
                state.vault_name_for_dialog(vault),
                vault.service.unapproved_source(),
            )
        };
        state.agent.ask_question(question, caller.terminal, caller.hung_up, judge)
    };
    // The browser's code is good for the second step too.
    let mut downloaded = None;
    let mut redeem = |second: LoginCode| {
        let pending = vault.service.redeem_sign_in(&*sign_in, &code, Some(&second))?;
        downloaded = Some(pending);
        Ok(())
    };
    let (outcome, wanted, approval) = if let CodeRequest::SecurityKey(challenge) = &request {
        let stop = |error: LoginError| Judgement::Stop(error.to_string());
        let outcome = security_key_step(state, caller, &ask, challenge, &stop, &mut redeem);
        (outcome, "the security key", SSO_SECURITY_KEY_APPROVAL)
    } else {
        let outcome = ask(prompt::Ask::Code, Some(code_source(&request)), &mut |response| {
            let typed = typed(response, true).to_string();
            match redeem(LoginCode { request: request.clone(), code: typed }) {
                Ok(()) => Judgement::Accept,
                Err(LoginError::WrongCode) => {
                    Judgement::Wrong(prompt::Rejection::CodeNotAccepted.into())
                }
                Err(error) => Judgement::Stop(error.to_string()),
            }
        });
        (outcome, "the code", SSO_CODE_APPROVAL)
    };
    match downloaded {
        Some(pending) => {
            unlock_downloaded(state, vault, caller, &pending, accept_kdf_change, approval)
        }
        None => {
            let ended = Ended { outcome, wanted, approval, kdf_changed: false, sso_required: None };
            finish_login(state, vault, caller, &known_account(state, vault), ended)
        }
    }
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
    use crate::daemon::{Daemon, Replacements};
    use crate::test_support::freed_memory::following_live_blocks;
    use crate::test_support::stack_residue::{leave_a_key_schedule, residue_below};
    use crate::test_support::{DialogAnswer, ScriptedDialog, client_caller};
    use crate::vault::tests::{FakeVaultAccount, LOGIN_CODE, MASTER_PASSWORD};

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
            sso_required: None,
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

    /// Regression: the master password stayed in the clear while the dialog for the code of
    /// the second step was open.
    #[test]
    fn a_login_holds_no_password_while_it_asks_for_the_code() {
        for (label, request) in [
            ("authenticator", CodeRequest::Authenticator),
            ("email", CodeRequest::Email { address: None }),
        ] {
            let sandbox = Sandbox::new(&format!("login-held-{label}"), VAULT_SECTION);
            let dialog = ScriptedDialog::answering(&[
                DialogAnswer::Secret(MASTER_PASSWORD),
                DialogAnswer::Secret("000000"),
                DialogAnswer::Secret(LOGIN_CODE),
            ]);
            let replacements = Replacements {
                approver: Some(Box::new(dialog.clone())),
                vault_account: Some(Box::new(FakeVaultAccount::logged_out().asking_for(request))),
                ..Replacements::default()
            };
            let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
            let held = dialog.copies_held_while_open(MASTER_PASSWORD, 2);
            let requester = Requester::default();
            let caller = client_caller(&requester);

            let status = following_live_blocks(|| {
                login(daemon.state(), &caller, Some("ana@example.com"), false)
            });

            assert!(status.is_ok(), "({label}, login): received: {status:?}");
            assert_eq!(
                *held.lock().unwrap(),
                [0, 0],
                "({label}, copies of the password held in each dialog): expected none"
            );
        }
    }

    /// Regression: the wipe before a dialog stopped short of what the decryption with a
    /// 4096-bit account key leaves.
    #[test]
    fn a_dialog_opens_over_a_stack_wiped_as_deep_as_a_request_goes() {
        let sandbox = Sandbox::new("login-stack", VAULT_SECTION);
        let dialog = ScriptedDialog::answering(&[DialogAnswer::Approve]);
        let replacements = Replacements {
            approver: Some(Box::new(dialog.clone())),
            vault_account: Some(Box::new(FakeVaultAccount::logged_out())),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let (seen, residue) = mpsc::channel();
        dialog.while_open(move || seen.send(residue_below()).unwrap());
        let requester = Requester::default();
        let question = client_caller(&requester).question(
            prompt::Ask::Confirm,
            daemon.state().vault_for(None).unwrap().dialog_subject("ana@example.com"),
            prompt::Action::Login,
            None,
            None,
        );

        leave_a_key_schedule();
        daemon.state().agent.ask_question(question, None, &|| false, &mut |_| Judgement::Accept);

        let left = residue.try_recv();
        assert_eq!(left, Ok(0), "(marker bytes on the stack while the dialog is open)");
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

#[cfg(test)]
mod sso_tests;
