// SPDX-License-Identifier: GPL-3.0-or-later

//! The PIN of a security key, asked in the agent's approval dialog.
//!
//! A key made with `verify-required` wants its PIN before it signs. The dialog is the one
//! every other secret is typed in: a secret field named for the key, the same timeout, the
//! same withdrawal when the client leaves. A PIN the key does not take comes back as a
//! rejection, so the person tries again where they are and sees the tries left.
//!
//! The PIN lives in the response the prompter sent, which wipes itself, and is lent to the
//! check as a slice. It is not part of the audit, an error or a debug string.

use std::sync::{OnceLock, PoisonError};

use chaveiro_prompt_proto as proto;

use super::{
    Agent, Approver, Described, DialogAbout, KeyEntry, Requester, ask_prompter, process_for_prompt,
    subject_of,
};
use crate::security_key::pin::{PinAsked, PinAsker, PinCheck, PinQuestion};
use chaveiro_core::engine::Prompter;
use chaveiro_core::refusal_pause::PausedRetry;

/// What the dialog says when the field is sent empty.
const PIN_REQUIRED: &str = proto::Rejection::TypePin.english();

/// Asks the user for the PIN of one signature's key through `approver`.
pub(super) struct PinDialog<'a> {
    pub(super) agent: &'a Agent,
    pub(super) approver: &'a dyn Approver,
    pub(super) entry: &'a KeyEntry,
    pub(super) described: &'a Described,
    pub(super) requester: &'a Requester,
    /// True when the caller already holds the dialog turn, so the asker must not wait for it.
    pub(super) holds_turn: bool,
    /// How many locks had reached the key when the signature was allowed: one more ends it.
    pub(super) locks_seen: u64,
    /// Set when the PIN was refused. The device only learns that it gets none.
    pub(super) refusal: OnceLock<PinRefusal>,
}

/// Why the PIN of a signature was not given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PinRefusal {
    /// In the dialog.
    Denied,
    /// A moment before, to the same process, so no dialog opened.
    Paused(PausedRetry),
    /// Not the user: a reload took the key or the origin away while the question waited in
    /// line, so no dialog opened. The reason as the audit log names it.
    Reloaded(&'static str),
}

impl PinDialog<'_> {
    fn request(&self, id: &str, question: &PinQuestion) -> proto::PromptRequest {
        let settings = self.agent.settings();
        proto::PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: id.to_owned(),
            ask: proto::Ask::Pin,
            subject: subject_of(self.entry),
            action: self.described.action.clone(),
            origin: self.described.prompt_origin.clone(),
            process: process_for_prompt(
                self.requester,
                &self.described.action,
                &self.described.prompt_origin,
            ),
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: self.entry.source.vault_name(),
            unapproved_source: None,
            pin_tries_left: question.retries,
            pin_device_may_lack_key: question.may_lack_key,
            timeout_ms: u64::try_from(settings.prompt_timeout.as_millis()).unwrap_or(u64::MAX),
            sign_session: None,
        }
    }
}

impl PinAsker for PinDialog<'_> {
    fn can_ask(&self) -> bool {
        self.approver.available() != Prompter::Unavailable
    }

    fn ask(
        &self,
        question: &PinQuestion,
        cancelled: &dyn Fn() -> bool,
        check: &mut dyn FnMut(&[u8]) -> PinCheck,
    ) -> PinAsked {
        // One dialog at a time, as every other question: this one waits in line unless the
        // request already holds its place.
        let _turn = (!self.holds_turn)
            .then(|| self.agent.prompt_turn.lock().unwrap_or_else(PoisonError::into_inner));
        if cancelled() {
            return PinAsked::Cancelled;
        }
        if let Some(reason) = self.agent.refused_since_reload(self.entry, self.described) {
            self.refusal.get_or_init(|| PinRefusal::Reloaded(reason));
            return PinAsked::Declined;
        }
        let about = DialogAbout::signature(self.entry);
        let process = self.requester.lineage.as_ref().map(|lineage| &lineage.process);
        // The dialog in front may have been this process's, refused.
        if let Some(retry) = self.agent.paused_retry(&about, process) {
            self.refusal.get_or_init(|| PinRefusal::Paused(retry));
            return PinAsked::Declined;
        }
        let id = self
            .agent
            .next_request_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .to_string();
        let request = self.request(&id, question);

        let mut taken = false;
        let mut declined = false;
        let mut broke_contract = false;
        let outcome = ask_prompter(self.approver, request, cancelled, &mut |response| {
            if response.id != id {
                broke_contract = true;
                return proto::Verdict::Cancelled;
            }
            if response.decision == proto::Decision::Deny {
                declined = true;
                self.refusal.get_or_init(|| PinRefusal::Denied);
                self.agent.pause_after_denial(about.clone(), process);
                return proto::Verdict::Accepted;
            }
            let Some(secret) =
                response.secret.as_ref().filter(|secret| !secret.expose().is_empty())
            else {
                return super::Said::words(PIN_REQUIRED).rejected();
            };
            match check(secret.expose().as_bytes()) {
                PinCheck::Accepted => {
                    taken = true;
                    proto::Verdict::Accepted
                }
                PinCheck::Rejected(message) => super::Said::words(message).rejected(),
                // The authenticator ends the question and says why itself.
                PinCheck::Stop => {
                    declined = true;
                    proto::Verdict::Cancelled
                }
            }
        });

        match outcome {
            _ if taken => PinAsked::Done,
            _ if declined => PinAsked::Declined,
            _ if broke_contract => {
                PinAsked::Failed("an answer to a request that was not this one".to_owned())
            }
            super::AskOutcome::Answered => PinAsked::Failed("an answer with no PIN".to_owned()),
            super::AskOutcome::TimedOut => PinAsked::TimedOut,
            super::AskOutcome::Cancelled => PinAsked::Cancelled,
            super::AskOutcome::Failed(reason) => PinAsked::Failed(reason),
        }
    }
}
