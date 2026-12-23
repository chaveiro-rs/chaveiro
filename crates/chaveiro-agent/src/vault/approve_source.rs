// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault-approve-source`: approving, at a client's terminal, the vault sources the
//! configuration baseline does not name, on a device where no dialog can open.
//!
//! A click proves nothing a program could not do, so the approval asks for the one thing
//! only the user holds: the master password of the vault whose key authenticated the
//! baseline in this run. The password is never checked by the source it is for, which may
//! be the very thing the user is worried about: the agent derives from it the key the
//! baseline was verified with, and accepts only an answer that makes that key. A server that
//! says yes to every password makes another key, and fails.
//!
//! What this cannot vouch for is spelled out in `docs/security.md`, and in the module doc
//! of [`crate::reload_approval`], whose rule it is an exception to.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_core::source_words::Fit;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ApprovedVaultSource, ControlError, ErrorCode, VaultSourceApproved};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};

use super::commands::{audit_outcome_of, caller_event, not_answered};
use super::{VaultError, VaultService, VaultState};
use crate::baseline::{ConfigBaseline, SealingRefusal, VAULT_LABEL};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};

/// The operation, as the errors name it.
const OPERATION: &str = "vault approve-source";

/// The purpose of the records of an approval.
pub(crate) const APPROVE_SOURCES: &str = "approve vault sources";

/// The [`ControlError::reason`] and audit reason of an approval refused before anything was
/// asked, for a reason other than the baseline.
const REFUSED: &str = "refused";

/// What the terminal says when the password makes another key than the baseline's.
const WRONG_PASSWORD: prompt::Rejection = prompt::Rejection::WrongMasterPassword;

/// A vault that would be approved, with the words the user reads.
struct Candidate<'state> {
    vault: &'state OpenVault,
    identity: String,
    words: String,
    approved: Option<String>,
}

/// Whether `password` is the master password of the account that `sealing` reads: it makes
/// the very key that verified the baseline. Nothing but the cached account is asked, and the
/// key it makes is wiped when this returns.
pub(crate) fn judge_sealing_password(
    baseline: &ConfigBaseline,
    sealing: &VaultService,
    password: &str,
) -> Judgement {
    match sealing.derived_key_for_password(password, VAULT_LABEL) {
        Ok(derived) => {
            if baseline.is_the_verifying_key(&derived) {
                Judgement::Accept
            } else {
                Judgement::Wrong(WRONG_PASSWORD.into())
            }
        }
        Err(VaultError::WrongPassword) => Judgement::Wrong(WRONG_PASSWORD.into()),
        Err(VaultError::Unavailable(reason)) => Judgement::Stop(reason),
    }
}

/// A refusal before anything was asked: the error, and the record of it.
fn refuse(
    state: &DaemonState,
    caller: &Caller<'_>,
    reason: &str,
    expected: &str,
    received: &str,
) -> ControlError {
    state.audit.record(caller_event(
        AuditEvent {
            purpose: Some(format!(
                "{APPROVE_SOURCES}: refused, expected {expected} | received: {received}"
            )),
            reason: Some(reason.to_owned()),
            ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Refused)
        },
        caller,
    ));
    ControlError::new(
        ErrorCode::Failed,
        format!("({OPERATION}): expected {expected} | received: {received}"),
    )
    .with_reason(reason)
}

/// Answers `vault-approve-source`: names the vaults and the sources it would approve, asks
/// for the master password of the vault that authenticated the baseline, and approves them
/// when it makes that vault's key.
pub(crate) fn approve(
    state: &DaemonState,
    caller: &Caller<'_>,
) -> Result<VaultSourceApproved, ControlError> {
    // A dialog that can open approves with the proof it asks for there; the terminal is a
    // fallback for a device that has none.
    match state.agent.prompter_with(caller.terminal) {
        Prompter::Terminal => {}
        Prompter::Graphical => {
            return Err(refuse(
                state,
                caller,
                REFUSED,
                "a device with no dialog to approve in",
                "a dialog that can open: unlock the vault there and approve its warning, or \
                 `chaveiro reload`",
            ));
        }
        Prompter::Unavailable => {
            return Err(refuse(
                state,
                caller,
                REFUSED,
                "a terminal to type the master password in",
                "none: run it from a terminal, where `chaveiro vault approve` offers one",
            ));
        }
    }

    let sealing = match state.baseline.sealing() {
        Ok(sealing) => sealing,
        Err(why) => {
            return Err(refuse(
                state,
                caller,
                SealingRefusal::REASON,
                "a baseline of the configuration that an unlock of this run verified",
                &why.received(),
            ));
        }
    };
    let Some(sealing_vault) = state.vaults().iter().find(|vault| vault.name == sealing.vault)
    else {
        return Err(refuse(
            state,
            caller,
            SealingRefusal::REASON,
            "the vault that authenticated the baseline to be open",
            &format!("vault {:?}, which is not open", sealing.vault),
        ));
    };
    // The vault vouching for the rest must itself read what the user approved: a source
    // that changed under the same name has no word to give.
    let sealing_identity = sealing_vault.configured_source.identity();
    if !state.baseline.names_verified(&sealing_vault.name, &sealing_identity) {
        return Err(refuse(
            state,
            caller,
            "sealing-source-changed",
            "the vault that authenticated the baseline to read the source the baseline names",
            &format!(
                "vault {:?} reads {}, which the baseline does not name for it; approve it \
                 where a dialog can open, or `chaveiro reload` on a device that has one",
                sealing_vault.name,
                sealing_vault.source_label_words(Fit::Whole)
            ),
        ));
    }
    let account = match sealing_vault.service.state() {
        VaultState::Locked { email, .. } | VaultState::Unlocked { email, .. } => email,
        VaultState::LoggedOut { .. } => {
            return Err(refuse(
                state,
                caller,
                REFUSED,
                "an account of the vault that authenticated the baseline on this device",
                "none: it is logged out",
            ));
        }
    };

    let candidates = candidates(state, caller)?;
    if candidates.is_empty() {
        return Err(refuse(
            state,
            caller,
            REFUSED,
            "a vault whose source the baseline does not name",
            "every vault asked about reads a source it names already",
        ));
    }
    let sources: Vec<prompt::VaultSourceApproval> = candidates
        .iter()
        .map(|candidate| prompt::VaultSourceApproval {
            vault: candidate.vault.name.clone(),
            identity: candidate.words.clone(),
            approved: candidate.approved.clone(),
        })
        .collect();
    let purpose = purpose_of(&candidates);

    let question = Question {
        burst_seconds: None,
        ask: prompt::Ask::MasterPassword,
        subject: sealing_vault.dialog_subject(&account),
        action: prompt::Action::ApproveVaultSources { sources },
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(sealing_vault),
        // The password asked for is the one of a vault the baseline names, which is the
        // point: nothing here goes to the source being approved.
        unapproved_source: None,
    };
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let typed = response.secret.as_ref().map_or("", prompt::Secret::expose);
            judge_sealing_password(&state.baseline, &sealing_vault.service, typed)
        });
    let record = |outcome: AuditOutcome, reason: Option<&str>, approval: Option<&str>| {
        state.audit.record(caller_event(
            AuditEvent {
                purpose: Some(purpose.clone()),
                subject: Some(sealing_vault.source_label_words(Fit::Whole)),
                vault: sealing_vault.audit_name(),
                reason: reason.map(str::to_owned),
                approval: approval.map(str::to_owned),
                ..AuditEvent::new(AuditAction::Policy, outcome)
            },
            caller,
        ));
    };
    if outcome != QuestionOutcome::Accepted {
        if outcome.is_worth_recording() {
            record(audit_outcome_of(&outcome), outcome.audit_reason(), None);
        }
        let asker = state.agent.prompter_with(caller.terminal);
        return Err(not_answered(OPERATION, "the master password", outcome, asker));
    }

    let mut recorded = true;
    for candidate in &candidates {
        recorded &= state.baseline.approve_source(&candidate.vault.name, &candidate.identity);
    }
    record(AuditOutcome::Allowed, None, Some("master-password"));
    // Each vault's dialogs stop warning, and a sync held back for the source goes ahead.
    state.follow_source_approvals();
    Ok(VaultSourceApproved {
        approved: candidates
            .iter()
            .map(|candidate| ApprovedVaultSource {
                vault: candidate.vault.name.clone(),
                source: candidate.words.clone(),
            })
            .collect(),
        recorded,
    })
}

/// The vaults to approve: the one the request names, or every vault the baseline does not
/// trust.
fn candidates<'state>(
    state: &'state DaemonState,
    caller: &Caller<'_>,
) -> Result<Vec<Candidate<'state>>, ControlError> {
    let named = match caller.vault {
        Some(_) => Some(state.vault_for(caller.vault)?),
        None => None,
    };
    Ok(state
        .vaults()
        .iter()
        .filter(|vault| named.is_none_or(|named| std::ptr::eq(named, *vault)))
        .filter(|vault| !state.baseline.trusts(&vault.name, &vault.configured_source))
        .map(|vault| {
            let identity = vault.configured_source.identity();
            let (words, approved) = state.baseline.words_of_approval(&vault.name, &identity);
            Candidate { vault, identity, words, approved }
        })
        .collect())
}

/// What the audit log says an approval is about: each vault with the source it would read,
/// whole.
fn purpose_of(candidates: &[Candidate<'_>]) -> String {
    let each: Vec<String> = candidates
        .iter()
        .map(|candidate| format!("{} reads {}", candidate.vault.name, candidate.identity))
        .collect();
    format!("{APPROVE_SOURCES}: {}", each.join("; "))
}

#[cfg(test)]
mod tests;
