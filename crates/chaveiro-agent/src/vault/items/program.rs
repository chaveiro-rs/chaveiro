// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault-run`: the fields a program is about to be started with, released together.
//!
//! One dialog names the program and every field, and the fields go out all of them or
//! none. The program is what the client says it is: the dialog shows it beside the process
//! that asked, and a client that lies gets no more than it could read with `vault-get`.
//! Each field is one audit record, with the program.

use chaveiro_core::audit::{AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Gate;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, MAX_RUN_FIELDS, SecretText, VaultFieldValue, VaultRunField,
};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};

use super::super::commands::{
    audit_outcome_of, judge_master_password, logged_out, not_answered, open_vault,
};
use super::super::{PRIVATE_KEY_REFUSAL, RevealedSecret, VaultState};
use super::{
    FoundField, ItemField, PRIVATE_KEY_FIELD, Refusal, VaultItem, absent_field, find_field,
    find_item, gate_question, hidden_field, is_filled, label_of_asked_field, may_be_named,
    plain_value, reveal_event, shown_name,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::unix_now;

/// A field asked for, found on its item.
struct Wanted<'a> {
    variable: &'a str,
    item: &'a VaultItem,
    field: FoundField,
}

/// Answers `vault-run`: the values of `fields`, in order, for `program`.
pub(crate) fn run(
    state: &DaemonState,
    caller: &Caller<'_>,
    program: &str,
    fields: &[VaultRunField],
) -> Result<Vec<VaultFieldValue>, ControlError> {
    // The names go into the dialog and the log as they are, on one line each.
    let is_a_name = |text: &str| !text.is_empty() && !text.chars().any(char::is_control);
    if !is_a_name(program)
        || fields.is_empty()
        || fields.len() > MAX_RUN_FIELDS
        || !fields.iter().all(|asked| is_a_name(&asked.variable))
    {
        return Err(ControlError::new(
            ErrorCode::Failed,
            format!(
                "(vault run): expected a program, 1 to {MAX_RUN_FIELDS} fields and a variable \
                 for each, none with control characters | received: program {program:?} and {} \
                 fields",
                fields.len()
            ),
        ));
    }
    let Some(first) = fields.first() else {
        return Err(ControlError::new(
            ErrorCode::Failed,
            "(vault run): expected a field | received: none".to_owned(),
        ));
    };
    let vault = open_vault(state, caller)?;
    let record = |event: AuditEvent| {
        state.audit.record(AuditEvent { program: Some(program.to_owned()), ..event });
    };
    // A refusal is one record, about the field it was made over.
    let refuse = |item: &str, item_id: Option<&str>, field: &str, refusal: Refusal| {
        record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..reveal_event(caller, AuditOutcome::Refused, item, item_id, field)
        });
        refusal.error.with_reason(refusal.reason)
    };
    if let Some(asked) =
        fields.iter().find(|asked| asked.field.eq_ignore_ascii_case(PRIVATE_KEY_FIELD))
    {
        let refusal = Refusal::new("ssh-private-key", PRIVATE_KEY_REFUSAL.to_owned());
        return Err(refuse(&asked.item, None, PRIVATE_KEY_FIELD, refusal));
    }

    // Set when the master password was typed already: it is the approval.
    let mut approved_with = None;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => {
            let refusal =
                Refusal { reason: "logged-out", error: logged_out(vault, "read its items") };
            return Err(refuse(&first.item, None, &first.field, refusal));
        }
        VaultState::Locked { .. } => {
            // Nothing can be looked up yet: the dialog shows items and fields as asked for.
            let shown = fields
                .iter()
                .map(|asked| prompt::ProgramField {
                    variable: asked.variable.clone(),
                    item: asked.item.clone(),
                    field: label_of_asked_field(&asked.field),
                })
                .collect();
            let outcome = ask(state, vault, caller, program, shown, prompt::Ask::MasterPassword);
            if outcome != QuestionOutcome::Accepted {
                if outcome.is_worth_recording() {
                    for asked in fields {
                        record(AuditEvent {
                            reason: outcome.audit_reason().map(str::to_owned),
                            ..reveal_event(
                                caller,
                                audit_outcome_of(&outcome),
                                &asked.item,
                                None,
                                &asked.field,
                            )
                        });
                    }
                }
                let asker = state.agent.prompter_with(caller.terminal);
                return Err(not_answered("run", "the master password", outcome, asker));
            }
            approved_with = Some("master-password");
        }
        VaultState::Unlocked { .. } => {}
    }

    let matchers: Vec<_> = fields.iter().map(|asked| may_be_named(&asked.item)).collect();
    let items = vault
        .service
        .items_matching(false, &|id, name| matchers.iter().any(|matches| matches(id, name)))
        .map_err(|error| {
            let refusal = Refusal::new("unavailable", error.to_string());
            refuse(&first.item, None, &first.field, refusal)
        })?;
    // Every field is found before anything is asked: a dialog that could only end in
    // "no such item" asks the user for nothing.
    let mut wanted = Vec::with_capacity(fields.len());
    for asked in fields {
        let item = find_item(&items, &asked.item)
            .map_err(|refusal| refuse(&asked.item, None, &asked.field, refusal))?;
        let name = shown_name(item);
        let field = find_field(item, &asked.field)
            .map_err(|refusal| refuse(name, Some(&item.id), &asked.field, refusal))?;
        if !is_filled(item, field.field) {
            let absent = absent_field(name, &field.name);
            return Err(refuse(name, Some(&item.id), &field.name, absent));
        }
        if let Some(refusal) = hidden_field(item, &field) {
            return Err(refuse(name, Some(&item.id), &field.name, refusal));
        }
        wanted.push(Wanted { variable: &asked.variable, item, field });
    }
    let record_all = |outcome, reason: Option<&str>, approval: Option<&str>| {
        for wanted in &wanted {
            record(AuditEvent {
                reason: reason.map(str::to_owned),
                approval: approval.map(str::to_owned),
                ..reveal_event(
                    caller,
                    outcome,
                    shown_name(wanted.item),
                    Some(&wanted.item.id),
                    &wanted.field.name,
                )
            });
        }
    };

    let secrets = wanted.iter().filter(|wanted| wanted.field.field.is_secret());
    let approval = match approved_with {
        Some(approval) => approval,
        None if secrets.clone().next().is_none() => "none",
        None => {
            // One item with the re-prompt makes the whole request ask for the password.
            let gate = if secrets.clone().any(|wanted| wanted.item.reprompt) {
                Gate::Master
            } else {
                state.vault_cli_gate(&vault.name)
            };
            let (mut wanted_answer, mut approval) = gate_question(gate);
            // A terminal never answers yes or no: the master password stands in.
            if wanted_answer == Some(prompt::Ask::Confirm)
                && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
            {
                (wanted_answer, approval) = (Some(prompt::Ask::MasterPassword), "master-password");
            }
            if let Some(wanted_answer) = wanted_answer {
                let shown = wanted
                    .iter()
                    .map(|wanted| prompt::ProgramField {
                        variable: wanted.variable.to_owned(),
                        item: shown_name(wanted.item).to_owned(),
                        field: wanted.field.label.clone(),
                    })
                    .collect();
                let outcome = ask(state, vault, caller, program, shown, wanted_answer);
                if outcome != QuestionOutcome::Accepted {
                    if outcome.is_worth_recording() {
                        record_all(audit_outcome_of(&outcome), outcome.audit_reason(), None);
                    }
                    let what = if wanted_answer == prompt::Ask::Confirm {
                        "an approval"
                    } else {
                        "the master password"
                    };
                    let asker = state.agent.prompter_with(caller.terminal);
                    return Err(not_answered("run", what, outcome, asker));
                }
            }
            approval
        }
    };

    let mut values = Vec::with_capacity(wanted.len());
    for wanted in &wanted {
        let item = wanted.item;
        let revealed: Result<Option<RevealedSecret>, _> = match wanted.field.field {
            ItemField::Username => Ok(plain_value(item.username.clone())),
            ItemField::Uris => Ok(plain_value(Some(item.uris.join("\n")))),
            ItemField::PublicKey => Ok(plain_value(item.public_key.clone())),
            ItemField::Fingerprint => Ok(plain_value(item.fingerprint.clone())),
            ItemField::AttachmentList => Ok(plain_value(Some(super::attachment_lines(item)))),
            // No name of a field finds a file: `vault attachment get` releases those.
            ItemField::Attachment => Ok(None),
            ItemField::Secret(secret) => vault.service.reveal(&item.id, secret, unix_now()),
        };
        let refusal = match revealed {
            Ok(Some(revealed)) => {
                values.push(VaultFieldValue {
                    item: shown_name(item).to_owned(),
                    item_id: item.id.clone(),
                    field: wanted.field.name.clone(),
                    value: SecretText::new(String::from(revealed.value.as_str())),
                    seconds_remaining: revealed.seconds_remaining,
                });
                continue;
            }
            // A value stored empty decrypts to nothing: the list could not tell.
            Ok(None) => absent_field(shown_name(item), &wanted.field.name),
            Err(error) => Refusal::new("unavailable", error.to_string()),
        };
        record_all(AuditOutcome::Failed, Some(refusal.reason), Some(approval));
        return Err(refusal.error.with_reason(refusal.reason));
    }
    vault.service.mark_used();
    record_all(AuditOutcome::Allowed, None, Some(approval));
    Ok(values)
}

/// Asks the user, in one dialog, to let `fields` go to `program`.
fn ask(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    program: &str,
    fields: Vec<prompt::ProgramField>,
    ask: prompt::Ask,
) -> QuestionOutcome {
    let question = Question {
        ask,
        burst_seconds: None,
        subject: prompt::Subject::Program { program: program.to_owned() },
        action: prompt::Action::RunProgram { fields },
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(vault),
        unapproved_source: vault
            .service
            .unapproved_source_for_unlock()
            .filter(|_| ask == prompt::Ask::MasterPassword),
    };
    state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| match ask {
        prompt::Ask::MasterPassword => judge_master_password(vault, response),
        _ => Judgement::Accept,
    })
}
