// SPDX-License-Identifier: GPL-3.0-or-later

//! Questions that are not about one signature: unlocking a vault, logging in.
//!
//! They go through the agent because the agent owns the user's attention: one dialog at a
//! time, whoever asks. The caller describes the question and judges each answer; the
//! agent queues it, times it and counts the wrong answers.

use std::sync::atomic::Ordering;

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_core::refusal_pause::PausedRetry;
use chaveiro_prompt_proto as proto;

use super::{
    Agent, Approver, AskOutcome, DialogAbout, MAX_SECRET_ATTEMPTS, RECENTLY_DENIED, ask_prompter,
};

/// What to ask the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// What the answer has to carry.
    pub ask: proto::Ask,
    /// The secret the question is about.
    pub subject: proto::Subject,
    /// What it will be used for.
    pub action: proto::Action,
    /// Where the request came from.
    pub origin: proto::Origin,
    /// The process that asked, when the transport could tell.
    pub process: Option<proto::Process>,
    /// The same process, told apart from one that later gets its id. A refused question
    /// is not asked again of it for a moment. `None` when the transport could not tell.
    pub asker: Option<ProcessIdentity>,
    /// Where the user finds the code, for [`proto::Ask::Code`].
    pub code_source: Option<proto::CodeSource>,
    /// The system check the dialog runs beside the master password field (Windows Hello).
    /// Dropped when the question goes to a prompter that does not run it: the judge then
    /// sees password answers only.
    pub quick_unlock: Option<proto::QuickUnlock>,
    /// One line about quick unlock to show above the password field, such as why it
    /// turned off. Dropped, as the check is, for a prompter that does not run quick unlock.
    pub quick_unlock_notice: Option<String>,
    /// The name of the vault the question is about, when the daemon serves several. Dropped
    /// for a prompter that does not name vaults ([`PrompterSupports::vault_names`]).
    ///
    /// [`PrompterSupports::vault_names`]: super::PrompterSupports::vault_names
    pub vault: Option<String>,
    /// The vault's source, when the configuration the user last approved does not name it.
    /// Sent to every prompter, unlike the check: one that cannot show it refuses the
    /// request, and the secret is not typed into a dialog that does not warn.
    pub unapproved_source: Option<proto::UnapprovedVaultSource>,
    /// Offers "allow this process for N seconds" beside an approval. The judge reads
    /// whether it was chosen from the response, and keeps the grant.
    pub burst_seconds: Option<u32>,
}

/// What the user reads when an answer is not taken: the agent's English sentence and, for
/// the sentences a terminal client words in its own language, the reason as a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// The sentence, in English: what a dialog and an older client show.
    pub message: String,
    /// The same as a value, when it is one of the sentences with a reason.
    pub reason: Option<proto::Rejection>,
}

impl Said {
    /// A sentence from a source that has only words, such as a line a device or a system
    /// check made up. It carries the reason when the words are exactly those of one, and
    /// is shown as it is wherever it goes otherwise (a line with a count in it, say).
    #[must_use]
    pub fn words(message: impl Into<String>) -> Self {
        let message = message.into();
        let reason = proto::Rejection::from_english(&message);
        Self { message, reason }
    }

    /// The verdict that shows it and asks again.
    #[must_use]
    pub fn rejected(self) -> proto::Verdict {
        proto::Verdict::Rejected { message: self.message, reason: self.reason }
    }
}

impl From<proto::Rejection> for Said {
    /// The reason, with its English sentence beside it.
    fn from(reason: proto::Rejection) -> Self {
        Self { message: reason.english().to_owned(), reason: Some(reason) }
    }
}

/// What the caller makes of one approving answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    /// The answer did what was asked. The dialog closes.
    Accept,
    /// The secret was wrong. The user reads the text and may try again.
    Wrong(Said),
    /// The answer did not do it, through no fault of what the user typed: a quick unlock
    /// that failed. The user reads the text and goes on with the password; the attempt is
    /// not counted as a wrong one.
    Retry(Said),
    /// Nothing the user types can help: the dialog closes with this reason.
    Stop(String),
}

/// How a question ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionOutcome {
    /// An answer was accepted.
    Accepted,
    /// The user said no.
    Denied,
    /// The secret was wrong too many times.
    TooManyAttempts,
    /// Nobody answered in time.
    TimedOut,
    /// Whoever asked went away.
    Cancelled,
    /// Nobody can be asked: there is no prompter, or no session to show it in.
    NoPrompter,
    /// The user refused the same question to the same process a moment ago, so it was
    /// refused without a dialog. Which retry of the pause it is decides whether it is
    /// worth a record: see [`QuestionOutcome::is_worth_recording`].
    RecentlyDenied(PausedRetry),
    /// The caller stopped the dialog, with its reason.
    Stopped(String),
    /// The prompter could not run or broke the contract.
    Failed(String),
}

impl QuestionOutcome {
    /// The outcome as the audit log names it. `None` for an accepted answer.
    #[must_use]
    pub const fn audit_reason(&self) -> Option<&'static str> {
        match self {
            Self::Accepted => None,
            Self::Denied => Some("user-denied"),
            Self::TooManyAttempts => Some("too-many-attempts"),
            Self::TimedOut => Some("timeout"),
            Self::Cancelled => Some("cancelled"),
            Self::NoPrompter => Some("no-prompter"),
            Self::RecentlyDenied(_) => Some(RECENTLY_DENIED),
            Self::Stopped(_) => Some("unavailable"),
            Self::Failed(_) => Some("prompter-failed"),
        }
    }

    /// False for a question refused during a pause after its first retry: a client in a
    /// loop sends many, and the refusal and the first retry already tell the story.
    #[must_use]
    pub const fn is_worth_recording(&self) -> bool {
        !matches!(self, Self::RecentlyDenied(PausedRetry::Later))
    }
}

/// What the user reads when an answer to `ask` holds no secret. A yes or no has no reason:
/// it needs no secret.
pub(super) fn answer_required(ask: proto::Ask) -> Said {
    match ask {
        proto::Ask::MasterPassword => proto::Rejection::TypeMasterPassword.into(),
        proto::Ask::Passphrase => proto::Rejection::TypePassphrase.into(),
        proto::Ask::Code => proto::Rejection::TypeCode.into(),
        proto::Ask::NewPassword => proto::Rejection::TypeNewPassword.into(),
        proto::Ask::Pin => proto::Rejection::TypePin.into(),
        proto::Ask::Confirm => Said { message: String::new(), reason: None },
    }
}

impl Agent {
    /// Asks the user `question`, after any dialog that is already open. `judge` sees each
    /// approving answer; `cancelled` is polled while waiting, in line and in the dialog.
    ///
    /// `terminal` is the terminal of the client that asked, when it offered one. It is
    /// asked only for a typed secret, and only when no dialog can open.
    pub fn ask_question(
        &self,
        question: Question,
        terminal: Option<&dyn Approver>,
        cancelled: &dyn Fn() -> bool,
        judge: &mut dyn FnMut(&proto::PromptResponse) -> Judgement,
    ) -> QuestionOutcome {
        self.ask_question_giving(question, terminal, cancelled, &mut |answer| judge(&answer))
    }

    /// [`Agent::ask_question`] for a judge that takes the answer, to drop what was typed
    /// before it waits for something itself.
    pub fn ask_question_giving(
        &self,
        question: Question,
        terminal: Option<&dyn Approver>,
        cancelled: &dyn Fn() -> bool,
        judge: &mut dyn FnMut(proto::PromptResponse) -> Judgement,
    ) -> QuestionOutcome {
        let about = DialogAbout::question(&question.subject, &question.action);
        let asker = question.asker;
        // Refused a moment ago: no dialog, and no wait in line for one.
        if let Some(retry) = self.paused_retry(&about, asker.as_ref()) {
            return QuestionOutcome::RecentlyDenied(retry);
        }
        let _turn = self.wait_for_turn();
        // The asker may have given up while it waited in line.
        if cancelled() {
            return QuestionOutcome::Cancelled;
        }
        // The dialog in front may have been this asker's, refused.
        if let Some(retry) = self.paused_retry(&about, asker.as_ref()) {
            return QuestionOutcome::RecentlyDenied(retry);
        }
        let Some((approver, _)) = self.approver_for(question.ask.needs_secret(), terminal) else {
            return QuestionOutcome::NoPrompter;
        };
        // A prompter that does not know the field would refuse the whole request.
        let quick_unlock = question.quick_unlock.filter(|_| approver.supports().quick_unlock_check);
        // An unlock the system check answers carries no password.
        let check_may_answer =
            quick_unlock.as_ref().is_some_and(|check| check.mode == proto::QuickUnlockMode::Unlock);

        let id = self.next_request_id.fetch_add(1, Ordering::Relaxed).to_string();
        let ask = question.ask;
        let request = proto::PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: id.clone(),
            ask,
            subject: question.subject,
            action: question.action,
            origin: question.origin,
            process: question.process,
            retention: None,
            burst_seconds: question.burst_seconds,
            code_source: question.code_source,
            quick_unlock,
            quick_unlock_notice: question.quick_unlock_notice,
            vault: question.vault,
            unapproved_source: question.unapproved_source,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: u64::try_from(self.settings().prompt_timeout.as_millis())
                .unwrap_or(u64::MAX),
            sign_session: None,
        };

        let mut ended: Option<QuestionOutcome> = None;
        let mut wrong_attempts = 0;
        let outcome = ask_prompter(approver, request, cancelled, &mut |response| {
            if response.id != id {
                ended = Some(QuestionOutcome::Failed(format!(
                    "(prompt response): expected id {id} | received: {}",
                    response.id
                )));
                return proto::Verdict::Cancelled;
            }
            if response.decision == proto::Decision::Deny {
                ended = Some(QuestionOutcome::Denied);
                return proto::Verdict::Accepted;
            }
            let has_answer =
                response.secret.as_ref().is_some_and(|secret| !secret.expose().is_empty());
            let checked = check_may_answer && response.quick_unlock.is_some();
            if ask.needs_secret() && !has_answer && !checked {
                return answer_required(ask).rejected();
            }
            match judge(response) {
                Judgement::Accept => {
                    ended = Some(QuestionOutcome::Accepted);
                    proto::Verdict::Accepted
                }
                Judgement::Wrong(said) => {
                    wrong_attempts += 1;
                    if wrong_attempts >= MAX_SECRET_ATTEMPTS {
                        ended = Some(QuestionOutcome::TooManyAttempts);
                        proto::Verdict::Cancelled
                    } else {
                        said.rejected()
                    }
                }
                Judgement::Retry(said) => said.rejected(),
                Judgement::Stop(reason) => {
                    ended = Some(QuestionOutcome::Stopped(reason));
                    proto::Verdict::Cancelled
                }
            }
        });

        match (outcome, ended) {
            (_, Some(QuestionOutcome::Denied)) => {
                self.pause_after_denial(about, asker.as_ref());
                QuestionOutcome::Denied
            }
            (_, Some(ended)) => ended,
            (AskOutcome::Answered, None) => QuestionOutcome::Failed(
                "(prompter): expected an answer before it finished | received: none".to_owned(),
            ),
            (AskOutcome::TimedOut, None) => QuestionOutcome::TimedOut,
            (AskOutcome::Cancelled, None) => QuestionOutcome::Cancelled,
            (AskOutcome::Failed(reason), None) => QuestionOutcome::Failed(reason),
        }
    }
}
