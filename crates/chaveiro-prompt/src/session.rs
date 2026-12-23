// SPDX-License-Identifier: GPL-3.0-or-later

//! One conversation with the daemon: what each thing the user does, and each verdict the
//! daemon sends, leads to.
//!
//! The window forwards events here and acts on the [`Step`] it gets back. Nothing in this
//! module knows about the toolkit, so every path a request can take is tested without a
//! window.

use std::io::{self, Write};

use chaveiro_prompt_proto::{
    Ask, Decision, PromptRequest, PromptResponse, QuickUnlockAnswer, QuickUnlockMode, Secret,
    Verdict, write_message,
};

/// What the window does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing: the event did not count.
    Stay,
    /// The answer is with the daemon; show that it is being checked.
    AwaitVerdict,
    /// The daemon refused the secret; show `message` and let the user try again.
    AskAgain {
        /// The daemon's words, such as "Wrong passphrase."
        message: String,
    },
    /// Done: close the window and exit.
    Finish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Asking,
    AwaitingVerdict,
    Finished,
}

/// The state of one request, and the pipe its answers go to.
#[derive(Debug)]
pub struct Session<W> {
    id: String,
    ask: Ask,
    retention_values: Vec<String>,
    /// What the request's Windows Hello check does, when it carries one.
    check: Option<QuickUnlockMode>,
    /// False when the daemon is not there to send a verdict, as when the request came from
    /// a file. The first answer then ends the session.
    verdict_expected: bool,
    answers: W,
    phase: Phase,
    /// The user refused while the daemon was checking an answer (Touch ID's sheet): the
    /// refusal is with the daemon, and whatever it answers ends the session.
    refused_while_checking: bool,
    /// Whether the next approval takes the signing session the request offers.
    sign_session: bool,
}

impl<W: Write> Session<W> {
    /// Starts the session for `request`, writing answers to `answers`.
    pub fn new(request: &PromptRequest, answers: W, verdict_expected: bool) -> Self {
        Self {
            id: request.id.clone(),
            ask: request.ask,
            retention_values: request
                .retention
                .as_ref()
                .map(|offered| offered.choices.clone())
                .unwrap_or_default(),
            check: request.quick_unlock.as_ref().map(|check| check.mode),
            verdict_expected,
            answers,
            phase: Phase::Asking,
            refused_while_checking: false,
            sign_session: false,
        }
    }

    /// Whether the next approval takes the signing session the request offers.
    pub fn choose_sign_session(&mut self, chosen: bool) {
        self.sign_session = chosen;
    }

    /// The user approved.
    ///
    /// `secret` is what the password field held and `retention_index` the selected
    /// retention. An approval without a secret the request asked for, or while an earlier
    /// answer is being checked, does not count. The moment after the window appears, when
    /// approving is held back, is the window's to enforce (see [`crate::grace`]).
    pub fn approve(
        &mut self,
        secret: String,
        retention_index: usize,
        burst: bool,
    ) -> io::Result<Step> {
        self.approve_with(secret, retention_index, burst, None)
    }

    /// The request's Windows Hello check ended with `answer` before the user typed the
    /// password: it answers an unlock on its own. Does not count for any other request.
    ///
    /// `burst` is the burst allowance chosen with the press that started the check: in the
    /// dialog of a key, that press approves its use.
    pub fn checked(&mut self, answer: QuickUnlockAnswer, burst: bool) -> io::Result<Step> {
        if !self.check_answers_unlock() {
            return Ok(Step::Stay);
        }
        self.approve_with(String::new(), 0, burst, Some(answer))
    }

    /// The user approved with `secret`, and the request's Windows Hello check, run once
    /// the secret was typed, ended with `answer`: the password and the outcome go together,
    /// as turning quick unlock on needs both.
    pub fn approve_checked(
        &mut self,
        secret: String,
        answer: QuickUnlockAnswer,
    ) -> io::Result<Step> {
        if self.check != Some(QuickUnlockMode::Enrol) {
            return Ok(Step::Stay);
        }
        self.approve_with(secret, 0, false, Some(answer))
    }

    /// Whether the request's check, run in the dialog or by the daemon, answers an unlock.
    fn check_answers_unlock(&self) -> bool {
        matches!(self.check, Some(QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon))
    }

    fn approve_with(
        &mut self,
        secret: String,
        retention_index: usize,
        burst: bool,
        quick_unlock: Option<QuickUnlockAnswer>,
    ) -> io::Result<Step> {
        let secret = Secret::new(secret);
        if self.phase != Phase::Asking {
            return Ok(Step::Stay);
        }
        // An unlock the check answered carries no password.
        let answered_by_check = quick_unlock.is_some() && self.check_answers_unlock();
        let secret = if self.ask.needs_secret() && !answered_by_check {
            if secret.expose().is_empty() {
                return Ok(Step::Stay);
            }
            Some(secret)
        } else {
            None
        };
        let response = PromptResponse {
            id: self.id.clone(),
            decision: Decision::Approve,
            secret,
            retention: self.retention_values.get(retention_index).cloned(),
            burst,
            sign_session: self.sign_session,
            quick_unlock,
        };
        write_message(&mut self.answers, &response)?;
        // A yes has nothing the daemon could refuse, so nothing is left to wait for.
        if self.verdict_expected && self.ask.needs_secret() {
            self.phase = Phase::AwaitingVerdict;
            Ok(Step::AwaitVerdict)
        } else {
            self.phase = Phase::Finished;
            Ok(Step::Finish)
        }
    }

    /// The user denied, by the button, the Escape key or closing the window.
    pub fn deny(&mut self) -> io::Result<Step> {
        if self.phase == Phase::Asking {
            let response = PromptResponse {
                id: self.id.clone(),
                decision: Decision::Deny,
                secret: None,
                retention: None,
                burst: false,
                quick_unlock: None,
                sign_session: false,
            };
            write_message(&mut self.answers, &response)?;
        }
        // While an answer is being checked, a second one would be out of turn; the window
        // closes and the daemon sees the pipe end.
        self.phase = Phase::Finished;
        Ok(Step::Finish)
    }

    /// The user refused while the daemon checks the press of a check it runs itself
    /// (Touch ID's sheet, which the dialog cannot close). The refusal goes to the daemon
    /// now, ahead of the sheet's outcome, so a check that then succeeds signs nothing, and
    /// the session ends with the daemon's verdict whatever it is. Sent once; does nothing
    /// outside such a wait.
    pub fn refuse_while_daemon_checks(&mut self) -> io::Result<()> {
        if self.phase != Phase::AwaitingVerdict
            || self.check != Some(QuickUnlockMode::UnlockInDaemon)
            || self.refused_while_checking
        {
            return Ok(());
        }
        let response = PromptResponse {
            id: self.id.clone(),
            decision: Decision::Deny,
            secret: None,
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        write_message(&mut self.answers, &response)?;
        self.refused_while_checking = true;
        Ok(())
    }

    /// The daemon replied to an answer.
    pub fn verdict(&mut self, verdict: Verdict) -> Step {
        // The refusal is already with the daemon: no password field to retry in.
        if self.refused_while_checking {
            return self.finish();
        }
        match verdict {
            Verdict::Rejected { message, .. } if self.phase == Phase::AwaitingVerdict => {
                self.phase = Phase::Asking;
                Step::AskAgain { message }
            }
            // A refusal of an answer that was never sent has nothing to retry.
            Verdict::Rejected { .. } if self.phase == Phase::Asking => Step::Stay,
            Verdict::Accepted | Verdict::Cancelled | Verdict::Rejected { .. } => self.finish(),
        }
    }

    /// The daemon closed its end, or the time ran out: nobody is left to answer.
    pub fn finish(&mut self) -> Step {
        self.phase = Phase::Finished;
        Step::Finish
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_prompt_proto::{
        Action, KeySource, Origin, PROTOCOL_VERSION, RetentionChoices, Subject, read_message,
    };

    use super::*;

    fn request(ask: Ask) -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "request-9".into(),
            ask,
            subject: Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshSignature { namespace: "git".into() },
            origin: Origin::Local,
            process: None,
            retention: Some(RetentionChoices {
                choices: vec!["never".into(), "15m".into(), "8h".into()],
                default: "8h".into(),
            }),
            burst_seconds: Some(30),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            timeout_ms: 60_000,
            sign_session: None,
        }
    }

    /// The answers a session wrote, decoded the way the daemon reads them.
    fn written(session: &Session<Vec<u8>>) -> Vec<PromptResponse> {
        let mut source = session.answers.as_slice();
        let mut responses = Vec::new();
        while let Ok(Some(response)) = read_message::<PromptResponse>(&mut source) {
            responses.push(response);
        }
        responses
    }

    #[test]
    fn approving_a_yes_or_no_request_answers_and_finishes() {
        let mut session = Session::new(&request(Ask::Confirm), Vec::new(), true);

        let step = session.approve(String::new(), 1, false);

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(
            written(&session),
            [PromptResponse {
                id: "request-9".into(),
                decision: Decision::Approve,
                secret: None,
                retention: Some("15m".into()),
                burst: false,
                quick_unlock: None,
                sign_session: false
            }]
        );
    }

    #[test]
    fn burst_approval_is_marked_in_the_answer() {
        let mut session = Session::new(&request(Ask::Confirm), Vec::new(), true);

        let step = session.approve(String::new(), 2, true);

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(written(&session).first().map(|response| response.burst), Some(true));
    }

    #[test]
    fn typed_secret_is_sent_at_once_and_waits_for_the_verdict() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        let step = session.approve("hunter2".into(), 2, false);

        assert_eq!(step.ok(), Some(Step::AwaitVerdict));
        let responses = written(&session);
        let secret = responses.first().and_then(|r| r.secret.as_ref()).map(Secret::expose);
        assert_eq!(secret, Some("hunter2"));
        assert_eq!(responses.first().and_then(|r| r.retention.as_deref()), Some("8h"));
    }

    #[test]
    fn empty_secret_is_not_an_answer() {
        let mut session = Session::new(&request(Ask::MasterPassword), Vec::new(), true);

        let step = session.approve(String::new(), 0, false);

        assert_eq!(step.ok(), Some(Step::Stay));
        assert_eq!(written(&session), []);
    }

    #[test]
    fn refused_secret_is_asked_again_and_the_second_answer_is_sent() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("wrong".into(), 0, false).ok(), Some(Step::AwaitVerdict));

        let refused = session
            .verdict(Verdict::Rejected { message: "Wrong passphrase.".into(), reason: None });
        assert_eq!(refused, Step::AskAgain { message: "Wrong passphrase.".into() });

        assert_eq!(session.approve("right".into(), 0, false).ok(), Some(Step::AwaitVerdict));
        assert_eq!(session.verdict(Verdict::Accepted), Step::Finish);
        let secrets: Vec<Option<String>> = written(&session)
            .iter()
            .map(|response| response.secret.as_ref().map(|secret| secret.expose().to_owned()))
            .collect();
        assert_eq!(secrets, [Some("wrong".to_owned()), Some("right".to_owned())]);
    }

    #[test]
    fn second_approval_while_the_first_is_checked_does_not_count() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("one".into(), 0, false).ok(), Some(Step::AwaitVerdict));

        let again = session.approve("two".into(), 0, false);

        assert_eq!(again.ok(), Some(Step::Stay));
        assert_eq!(written(&session).len(), 1);
    }

    #[test]
    fn secret_from_a_request_file_finishes_without_a_verdict() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), false);

        let step = session.approve("hunter2".into(), 0, false);

        assert_eq!(step.ok(), Some(Step::Finish));
    }

    #[test]
    fn denial_is_answered_and_finishes() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        let step = session.deny();

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(
            written(&session),
            [PromptResponse {
                id: "request-9".into(),
                decision: Decision::Deny,
                secret: None,
                retention: None,
                burst: false,
                quick_unlock: None,
                sign_session: false
            }]
        );
    }

    #[test]
    fn closing_while_an_answer_is_checked_sends_no_second_answer() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
        assert_eq!(session.approve("one".into(), 0, false).ok(), Some(Step::AwaitVerdict));

        let step = session.deny();

        assert_eq!(step.ok(), Some(Step::Finish));
        assert_eq!(written(&session).len(), 1);
    }

    #[test]
    fn cancellation_and_acceptance_finish_from_any_state() {
        for verdict in [Verdict::Cancelled, Verdict::Accepted] {
            let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);
            assert_eq!(session.verdict(verdict), Step::Finish);
            // Nothing is answered once the session is over.
            assert_eq!(session.approve("late".into(), 0, false).ok(), Some(Step::Stay));
            assert_eq!(written(&session), []);
        }
    }

    #[test]
    fn refusal_of_an_answer_that_was_never_sent_changes_nothing() {
        let mut session = Session::new(&request(Ask::Passphrase), Vec::new(), true);

        let step = session
            .verdict(Verdict::Rejected { message: "Wrong passphrase.".into(), reason: None });

        assert_eq!(step, Step::Stay);
        assert_eq!(session.approve("first".into(), 0, false).ok(), Some(Step::AwaitVerdict));
    }

    fn with_check(mode: QuickUnlockMode) -> PromptRequest {
        PromptRequest {
            ask: Ask::MasterPassword,
            action: Action::Unlock,
            retention: None,
            burst_seconds: None,
            quick_unlock: Some(chaveiro_prompt_proto::QuickUnlock {
                mode,
                credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
                challenge: "AAEC".into(),
            }),
            ..request(Ask::MasterPassword)
        }
    }

    fn signed() -> QuickUnlockAnswer {
        QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) }
    }

    #[test]
    fn a_check_answers_an_unlock_without_the_password_and_a_refusal_asks_for_it() {
        let mut session = Session::new(&with_check(QuickUnlockMode::Unlock), Vec::new(), true);

        let step = session.checked(QuickUnlockAnswer::Cancelled, false);
        assert_eq!(step.ok(), Some(Step::AwaitVerdict));
        let refused =
            Verdict::Rejected { message: "Windows Hello was cancelled.".into(), reason: None };
        assert_eq!(
            session.verdict(refused),
            Step::AskAgain { message: "Windows Hello was cancelled.".into() }
        );
        assert_eq!(session.approve("open sesame".into(), 0, false).ok(), Some(Step::AwaitVerdict));

        let responses = written(&session);
        assert_eq!(responses[0].quick_unlock, Some(QuickUnlockAnswer::Cancelled));
        assert_eq!(responses[0].secret, None, "(check answer): expected no password");
        assert_eq!(responses[1].quick_unlock, None, "(password answer): expected no check");
        assert_eq!(responses[1].secret.as_ref().map(Secret::expose), Some("open sesame"));
    }

    /// The dialog of a key whose vault is locked: Windows Hello unlocked it, and the agent
    /// refuses the check alone because the key's gate wants the password too.
    #[test]
    fn a_signed_check_of_a_key_refused_for_its_gate_leaves_the_password_to_type() {
        let signature = PromptRequest {
            action: Action::SshSignature { namespace: "git".into() },
            ..with_check(QuickUnlockMode::Unlock)
        };
        let mut session = Session::new(&signature, Vec::new(), true);
        let owed = "The vault is unlocked. This key also asks for the master password.";

        assert_eq!(session.checked(signed(), false).ok(), Some(Step::AwaitVerdict));
        assert_eq!(
            session.verdict(Verdict::Rejected { message: owed.into(), reason: None }),
            Step::AskAgain { message: owed.into() },
            "(refused check): expected the line over the password field"
        );
        assert_eq!(session.approve("open sesame".into(), 0, false).ok(), Some(Step::AwaitVerdict));
        assert_eq!(session.verdict(Verdict::Accepted), Step::Finish);

        let responses = written(&session);
        assert_eq!(responses[0].quick_unlock, Some(signed()), "(first answer): expected the check");
        assert_eq!(
            responses[1].secret.as_ref().map(Secret::expose),
            Some("open sesame"),
            "(second answer): expected the password"
        );
    }

    /// In a key's dialog the press that starts Windows Hello approves the use of the key,
    /// and the burst chosen with it goes with the check's answer.
    #[test]
    fn a_check_carries_the_burst_chosen_with_its_press() {
        let signature = PromptRequest {
            action: Action::SshSignature { namespace: "git".into() },
            burst_seconds: Some(30),
            ..with_check(QuickUnlockMode::Unlock)
        };
        for burst in [true, false] {
            let mut session = Session::new(&signature, Vec::new(), true);
            assert_eq!(session.checked(signed(), burst).ok(), Some(Step::AwaitVerdict));
            let sent: Vec<_> = written(&session).iter().map(|response| response.burst).collect();
            assert_eq!(sent, [burst], "(check answer, burst chosen {burst}): burst sent");
        }
    }

    #[test]
    fn a_check_counts_only_where_the_request_asked_for_it_and_only_once() {
        let mut plain = Session::new(&request(Ask::MasterPassword), Vec::new(), true);
        assert_eq!(plain.checked(signed(), false).ok(), Some(Step::Stay));
        assert_eq!(plain.approve_checked("pw".into(), signed()).ok(), Some(Step::Stay));
        assert_eq!(written(&plain), []);

        let mut enrol = Session::new(&with_check(QuickUnlockMode::Enrol), Vec::new(), true);
        let step = enrol.checked(signed(), false);
        assert_eq!(step.ok(), Some(Step::Stay), "(enrol): needs the password");

        let mut unlock = Session::new(&with_check(QuickUnlockMode::Unlock), Vec::new(), true);
        assert_eq!(unlock.checked(signed(), false).ok(), Some(Step::AwaitVerdict));
        assert_eq!(unlock.checked(signed(), false).ok(), Some(Step::Stay), "(while checked)");
        assert_eq!(unlock.verdict(Verdict::Accepted), Step::Finish);
        assert_eq!(written(&unlock).len(), 1);
    }

    /// Touch ID, which the daemon asks: the press goes as an answer with no password, the
    /// daemon's refusal brings the password field with its line, and the password then goes
    /// alone.
    #[test]
    fn a_press_for_a_check_the_daemon_runs_answers_without_the_password() {
        let signature = PromptRequest {
            action: Action::SshSignature { namespace: "git".into() },
            ..with_check(QuickUnlockMode::UnlockInDaemon)
        };
        let mut session = Session::new(&signature, Vec::new(), true);
        let cancelled = "Touch ID was cancelled.";

        assert_eq!(
            session.checked(QuickUnlockAnswer::Pressed, true).ok(),
            Some(Step::AwaitVerdict)
        );
        assert_eq!(
            session.verdict(Verdict::Rejected { message: cancelled.into(), reason: None }),
            Step::AskAgain { message: cancelled.into() },
            "(cancelled sheet): expected the line over the password field"
        );
        assert_eq!(session.approve("open sesame".into(), 0, false).ok(), Some(Step::AwaitVerdict));

        let responses = written(&session);
        assert_eq!(responses[0].quick_unlock, Some(QuickUnlockAnswer::Pressed));
        assert_eq!(responses[0].secret, None, "(press): expected no password");
        assert!(responses[0].burst, "(press): expected the burst chosen with it");
        assert_eq!(responses[1].quick_unlock, None, "(password answer): expected no check");
        assert_eq!(responses[1].secret.as_ref().map(Secret::expose), Some("open sesame"));
    }

    /// A refusal made while Touch ID's sheet is up goes to the daemon at once, once, and
    /// the session ends with whatever the daemon answers: a sheet that succeeds later
    /// approves nothing.
    #[test]
    fn a_refusal_while_the_daemon_checks_goes_ahead_of_its_verdict_and_ends_the_session() {
        let accepted = Verdict::Accepted;
        let cancelled_sheet =
            Verdict::Rejected { message: "Touch ID was cancelled.".into(), reason: None };
        for verdict in [accepted, cancelled_sheet, Verdict::Cancelled] {
            let mut session =
                Session::new(&with_check(QuickUnlockMode::UnlockInDaemon), Vec::new(), true);
            assert_eq!(
                session.checked(QuickUnlockAnswer::Pressed, false).ok(),
                Some(Step::AwaitVerdict)
            );

            session.refuse_while_daemon_checks().expect("the refusal is written");
            session.refuse_while_daemon_checks().expect("the second refusal is not written");

            assert_eq!(
                session.verdict(verdict.clone()),
                Step::Finish,
                "(verdict {verdict:?} after a refusal): expected the session to end"
            );
            let decisions: Vec<_> =
                written(&session).iter().map(|response| response.decision).collect();
            assert_eq!(
                decisions,
                [Decision::Approve, Decision::Deny],
                "(answers after a refusal, verdict {verdict:?}): expected the press, then one refusal"
            );
        }
    }

    #[test]
    fn a_refusal_outside_a_daemon_check_is_not_sent_ahead() {
        let mut asking =
            Session::new(&with_check(QuickUnlockMode::UnlockInDaemon), Vec::new(), true);
        asking.refuse_while_daemon_checks().expect("nothing to write");
        assert_eq!(written(&asking), [], "(refusal before any press): expected no answer");

        let mut password = Session::new(&request(Ask::MasterPassword), Vec::new(), true);
        assert_eq!(password.approve("wrong".into(), 0, false).ok(), Some(Step::AwaitVerdict));
        password.refuse_while_daemon_checks().expect("nothing to write");
        assert_eq!(
            written(&password).len(),
            1,
            "(refusal while the daemon checks a password): expected no extra answer"
        );
    }

    #[test]
    fn turning_quick_unlock_on_sends_the_password_with_the_check() {
        let mut session = Session::new(&with_check(QuickUnlockMode::Enrol), Vec::new(), true);
        assert_eq!(session.approve_checked(String::new(), signed()).ok(), Some(Step::Stay));

        let step = session.approve_checked("open sesame".into(), signed());

        assert_eq!(step.ok(), Some(Step::AwaitVerdict));
        let responses = written(&session);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].secret.as_ref().map(Secret::expose), Some("open sesame"));
        assert_eq!(responses[0].quick_unlock, Some(signed()));
    }

    /// A pipe whose reader went away.
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn answer_that_cannot_be_written_is_an_error_not_an_approval() {
        let mut session = Session::new(&request(Ask::Confirm), ClosedPipe, true);

        let step = session.approve(String::new(), 0, false);

        assert_eq!(step.map_err(|error| error.kind()), Err(io::ErrorKind::BrokenPipe));
    }
}
