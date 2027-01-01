// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault-search`: a search that also reads notes and the custom fields shown as text.
//!
//! Those are secrets, and a list decrypts neither. An answer that says which items match
//! tells something about them, and enough such answers spell them out, so the search is
//! asked as a read of a secret field is: by `[vault].cli_gate`, one dialog for each search,
//! naming the words. The answer is the matching items as `vault-items` lists them, never
//! the text that matched. Each value is decrypted on its own and wiped before the next.
//!
//! Never searched: hidden custom fields and every other secret, whatever
//! `hidden_field` refuses, and the notes and fields of an item with the master password
//! re-prompt.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::engine::Prompter;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use chaveiro_vault::model::{FieldKind, SecretField};
use zeroize::Zeroizing;

use super::{
    FoundField, ItemField, NOT_ASKED, gate_question, hidden_field, listed, missing_words,
    search_words,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::unix_now;
use crate::vault::commands::{
    audit_outcome_of, judge_master_password, logged_out, not_answered, open_vault, vault_event,
};
use crate::vault::transfer::vault_subject;
use crate::vault::{VaultItem, VaultState};

/// What the audit log records such a search as. The words are not in it: they may be part
/// of a secret.
const PURPOSE: &str = "search notes and fields";

/// Answers `vault-search`: the items outside the trash that hold every word of `search`,
/// in any order and any case, in their name, subtitle, URIs, notes or text fields, by name.
pub(crate) fn search(
    state: &DaemonState,
    caller: &Caller<'_>,
    search: &str,
    prompt: bool,
) -> Result<Vec<chaveiro_proto::VaultItem>, ControlError> {
    let words = search_words(search);
    if words.is_empty() {
        return Err(ControlError::new(
            ErrorCode::Failed,
            "(vault search): expected words to search for | received: none",
        ));
    }
    let vault = open_vault(state, caller)?;
    let approval = approve(state, vault, caller, &words, prompt)?;
    let items =
        vault.service.items().map_err(|error| failed(state, vault, caller, approval, &error))?;
    let mut found = Vec::new();
    for item in items {
        match holds_every_word(vault, &item, &words) {
            Ok(true) => found.push(item),
            Ok(false) => {}
            Err(error) => return Err(failed(state, vault, caller, approval, &error)),
        }
    }
    state.audit.record(AuditEvent {
        approval: Some(approval.to_owned()),
        ..search_event(vault, caller, AuditOutcome::Allowed)
    });
    found.sort_by_cached_key(|item| (item.name.to_lowercase(), item.id.clone()));
    Ok(found.into_iter().map(|item| listed(item, vault.kind)).collect())
}

fn search_event(vault: &OpenVault, caller: &Caller<'_>, outcome: AuditOutcome) -> AuditEvent {
    AuditEvent {
        purpose: Some(PURPOSE.to_owned()),
        ..vault_event(AuditAction::Reveal, outcome, &vault.source, caller)
    }
}

/// Records a search that was approved and could not be done.
fn failed(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    approval: &str,
    error: &impl std::fmt::Display,
) -> ControlError {
    state.audit.record(AuditEvent {
        reason: Some("unavailable".to_owned()),
        approval: Some(approval.to_owned()),
        ..search_event(vault, caller, AuditOutcome::Failed)
    });
    ControlError::new(ErrorCode::Failed, error.to_string()).with_reason("unavailable")
}

/// Asks what `cli_gate` asks before a secret is read, about the whole search, and gives
/// back the approval the audit log records. A locked vault asks for the master password,
/// which unlocks it: that is the approval.
fn approve(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    words: &[String],
    prompt: bool,
) -> Result<&'static str, ControlError> {
    let locked = match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "search its items")),
        VaultState::Locked { .. } => true,
        VaultState::Unlocked { .. } => false,
    };
    let (mut ask, mut approval) = gate_question(state.vault_cli_gate(&vault.name));
    if locked {
        (ask, approval) = (Some(prompt::Ask::MasterPassword), "master-password");
    }
    // As for a field: the press of the window's button is the confirmation.
    if caller.window && ask == Some(prompt::Ask::Confirm) {
        (ask, approval) = (None, "window");
    }
    if ask == Some(prompt::Ask::Confirm)
        && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
    {
        (ask, approval) = (Some(prompt::Ask::MasterPassword), "master-password");
    }
    let Some(ask) = ask else {
        return Ok(approval);
    };
    if !prompt {
        state.audit.record(AuditEvent {
            reason: Some(NOT_ASKED.to_owned()),
            ..search_event(vault, caller, AuditOutcome::Refused)
        });
        return Err(ControlError::new(
            ErrorCode::NotApproved,
            "(vault search): expected a search that needs no dialog | received: a request \
             that may not open one",
        )
        .with_reason(NOT_ASKED));
    }
    let question = Question {
        burst_seconds: None,
        ask,
        subject: vault_subject(vault),
        action: prompt::Action::SearchSecrets { words: words.join(" ") },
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
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            if ask == prompt::Ask::MasterPassword {
                judge_master_password(vault, response)
            } else {
                Judgement::Accept
            }
        });
    if outcome == QuestionOutcome::Accepted {
        return Ok(approval);
    }
    if outcome.is_worth_recording() {
        state.audit.record(AuditEvent {
            reason: outcome.audit_reason().map(str::to_owned),
            ..search_event(vault, caller, audit_outcome_of(&outcome))
        });
    }
    let wanted = if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
    let asker = state.agent.prompter_with(caller.terminal);
    Err(not_answered("vault search", wanted, outcome, asker))
}

/// Whether every word is in what the list shows of `item`, or in its notes or a text
/// field. Secrets are decrypted only while a word is still missing.
fn holds_every_word(
    vault: &OpenVault,
    item: &VaultItem,
    words: &[String],
) -> Result<bool, crate::vault::VaultError> {
    let mut missing = missing_words(item, words);
    if item.reprompt {
        return Ok(missing.is_empty());
    }
    let text_fields = item
        .custom_fields
        .iter()
        .enumerate()
        .filter(|(_, field)| field.kind == FieldKind::Text)
        .map(|(index, field)| (SecretField::CustomField(index), field.name.as_str()));
    for (secret, name) in std::iter::once((SecretField::Notes, "notes")).chain(text_fields) {
        if missing.is_empty() {
            break;
        }
        let field = FoundField {
            field: ItemField::Secret(secret),
            name: name.to_owned(),
            label: name.to_owned(),
        };
        if !item.stored_secrets.contains(&secret) || hidden_field(item, &field).is_some() {
            continue;
        }
        match vault.service.reveal(&item.id, secret, unix_now()) {
            Ok(Some(revealed)) => {
                let text = Zeroizing::new(revealed.value.to_lowercase());
                missing.retain(|word| !text.contains(word.as_str()));
            }
            Ok(None) => {}
            // One value that does not decrypt matches nothing; a vault that locked or
            // went away meanwhile ends the search.
            Err(_) if matches!(vault.service.state(), VaultState::Unlocked { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(missing.is_empty())
}
