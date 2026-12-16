// SPDX-License-Identifier: GPL-3.0-or-later

//! The Windows Hello check of a quick unlock: what the dialog asks the system for, and
//! what it tells the daemon came of it.
//!
//! The system sits behind [`HelloSystem`], so every path is tested with a fake;
//! [`WindowsHello`] is the real one.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_core::quick_unlock::is_credential_name;
use chaveiro_core::secret::SecretBytes;
use chaveiro_i18n::tr;
use chaveiro_platform::hello::{self, HelloCancel, HelloError};
use chaveiro_prompt_proto::{QuickUnlock, QuickUnlockAnswer, QuickUnlockMode, Secret};

/// What the dialog shows while Windows Hello is up.
#[must_use]
pub fn waiting() -> &'static str {
    tr!("Waiting for Windows Hello\u{2026}")
}

/// The line under [`waiting`] in an unlock. The dialog cannot close Windows Hello's prompt
/// for sure (issue 92), so the user does it, and the password field follows. It names the
/// prompt's own Cancel button: the dialog's deny button says "Cancel" too.
#[must_use]
pub fn cancel_for_password() -> &'static str {
    tr!("Close the Windows Hello prompt (its Cancel button) to type the master password")
}

/// The line under [`waiting`] while turning quick unlock on, where the password is typed
/// already.
#[must_use]
pub fn cancel_to_go_back() -> &'static str {
    tr!("Close the Windows Hello prompt (its Cancel button) to go back to the password")
}

/// The line under [`waiting`] once the user refused while Windows Hello is up: the dialog
/// refuses as soon as the prompt is gone, whatever Windows Hello answers.
#[must_use]
pub fn refused_waiting() -> &'static str {
    tr!("Refused. Close the Windows Hello prompt to finish.")
}

/// The button that starts Windows Hello in a dialog that opened inactive.
#[must_use]
pub fn use_hello() -> &'static str {
    tr!("Use Windows Hello")
}

/// The button that asks the daemon for Touch ID, in the dialog of a key whose vault is
/// locked.
#[must_use]
pub fn use_touch_id() -> &'static str {
    tr!("Use Touch ID")
}

/// What the dialog shows while the daemon's Touch ID sheet is up.
#[must_use]
pub fn waiting_for_touch_id() -> &'static str {
    tr!("Waiting for Touch ID\u{2026}")
}

/// The line under [`waiting_for_touch_id`]: the sheet's own Cancel button is the way back to
/// the password, and the dialog follows it.
#[must_use]
pub fn cancel_touch_id_for_password() -> &'static str {
    tr!("Cancel the Touch ID prompt to type the master password")
}

/// The line under [`waiting_for_touch_id`] once the user refused: the daemon has the
/// refusal, and the dialog ends when the sheet does, whatever the sheet answers.
#[must_use]
pub fn refused_waiting_for_touch_id() -> &'static str {
    tr!("Refused. Close the Touch ID prompt to finish.")
}

/// A key the system keeps, ready to sign.
pub trait HelloKey {
    /// Signs `challenge`; the system shows its prompt over `window` (an `HWND`).
    ///
    /// # Errors
    ///
    /// As the system or the user answered.
    fn sign(
        &self,
        challenge: &[u8],
        window: Option<u64>,
        cancel: &HelloCancel,
    ) -> Result<SecretBytes, HelloError>;
}

/// The system's store of keys: Windows Hello, or a fake.
pub trait HelloSystem: Send + Sync {
    /// The key `credential`. Shows nothing.
    ///
    /// # Errors
    ///
    /// [`HelloError::NotFound`] when there is none.
    fn open(&self, credential: &str) -> Result<Box<dyn HelloKey>, HelloError>;

    /// Makes the key `credential`, replacing one of that name. The system may show its
    /// prompt.
    ///
    /// # Errors
    ///
    /// As the system or the user answered.
    fn create(
        &self,
        credential: &str,
        cancel: &HelloCancel,
    ) -> Result<Box<dyn HelloKey>, HelloError>;
}

/// Runs `check` against `system` and says how it ended, for the response.
///
/// An unlock signs with the key there is. Turning quick unlock on signs with the key
/// there is too, or a new one when there is none: replacing a key that works would break
/// the quick unlock in force should the password typed with it be wrong. It signs twice
/// and refuses keys whose two signatures differ, which could never open what they sealed.
#[must_use]
pub fn run(
    system: &dyn HelloSystem,
    check: &QuickUnlock,
    window: Option<u64>,
    cancel: &HelloCancel,
) -> QuickUnlockAnswer {
    match signature(system, check, window, cancel) {
        Ok(signature) => QuickUnlockAnswer::Signed { signature: encode(&signature) },
        Err(error) => answer_for(error),
    }
}

fn signature(
    system: &dyn HelloSystem,
    check: &QuickUnlock,
    window: Option<u64>,
    cancel: &HelloCancel,
) -> Result<SecretBytes, HelloError> {
    let credential = check.credential.as_str();
    // The daemon names only keys of its own; a request for another program's key is not
    // one it sent. The shape is checked, not one namespace: the daemon puts the name of its
    // instance in the request, and the dialog needs no environment to agree with it.
    if !is_credential_name(credential) {
        return Err(HelloError::Failed {
            reason: format!(
                "(credential): expected chaveiro[-<16 hex>]-quick-unlock-<id> | received: \
                 {credential:?}"
            ),
        });
    }
    let challenge = STANDARD.decode(&check.challenge).map_err(|error| HelloError::Failed {
        reason: format!("(challenge): expected standard base64 | received: {error}"),
    })?;
    match check.mode {
        QuickUnlockMode::Unlock => system.open(credential)?.sign(&challenge, window, cancel),
        QuickUnlockMode::Enrol => {
            let key = match system.open(credential) {
                Err(HelloError::NotFound) => system.create(credential, cancel)?,
                opened => opened?,
            };
            let first = key.sign(&challenge, window, cancel)?;
            let second = key.sign(&challenge, window, cancel)?;
            if first.expose() != second.expose() {
                return Err(HelloError::Failed {
                    reason: "(Windows Hello signatures): expected the same signature twice | \
                             received: two different ones"
                        .to_owned(),
                });
            }
            Ok(first)
        }
        // The daemon asks the system for this one, over a button: the dialog has no key of
        // its own to sign with.
        QuickUnlockMode::UnlockInDaemon => Err(HelloError::Failed {
            reason: "(check): expected one the dialog runs | received: one the daemon runs"
                .to_owned(),
        }),
    }
}

fn answer_for(error: HelloError) -> QuickUnlockAnswer {
    match error {
        HelloError::Cancelled | HelloError::PrefersPassword => QuickUnlockAnswer::Cancelled,
        HelloError::NotFound => {
            QuickUnlockAnswer::CredentialGone { reason: HelloError::NotFound.to_string() }
        }
        HelloError::Unavailable { reason } => QuickUnlockAnswer::Unavailable { reason },
        HelloError::Failed { reason } => QuickUnlockAnswer::Failed { reason },
    }
}

/// The signature as the response carries it: padded standard base64, written into a string
/// sized up front so no reallocation leaves a copy behind, and wiped with the [`Secret`].
fn encode(signature: &SecretBytes) -> Secret {
    let mut text = String::with_capacity(signature.len().div_ceil(3) * 4);
    STANDARD.encode_string(signature.expose(), &mut text);
    Secret::new(text)
}

/// The dialog's checks across one request: which run is current, and the signature kept
/// from turning quick unlock on.
///
/// Each run gets a number and a [`HelloCancel`] of its own. A run given up on (the dialog
/// ended under it) is cancelled and its number retired, so its result, which may still
/// arrive, changes nothing.
///
/// Cancelling is a best effort: Windows may leave its prompt on screen (issue 92). So a run
/// stays [`Checks::pending`] until its result is back, given up on or not.
#[derive(Debug, Default)]
pub struct Checks {
    run: u64,
    cancel: HelloCancel,
    /// The run whose result has not come back yet.
    outstanding: Option<u64>,
    /// A signature from turning quick unlock on, kept for the next try after the daemon
    /// refused the password typed with it: the user is not asked for Windows Hello twice.
    kept: Option<QuickUnlockAnswer>,
}

impl Checks {
    /// No run yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Starts a run: its number, and the handle that cancels it.
    pub fn start(&mut self) -> (u64, HelloCancel) {
        self.cancel.cancel();
        self.run += 1;
        self.cancel = HelloCancel::new();
        self.outstanding = Some(self.run);
        (self.run, self.cancel.clone())
    }

    /// Gives up on the current run, and asks Windows to close its prompt. Windows may leave
    /// it up, so the run stays pending until its result is back.
    pub fn abandon(&mut self) {
        self.cancel.cancel();
        self.run += 1;
    }

    /// True while the last run started has not returned: its prompt may be on screen.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.outstanding.is_some()
    }

    /// Run `run` ended with `answer`: the answer to send, or `None` for a run given up on.
    /// A signature is kept for the next try.
    pub fn finished(&mut self, run: u64, answer: QuickUnlockAnswer) -> Option<QuickUnlockAnswer> {
        if self.outstanding == Some(run) {
            self.outstanding = None;
        }
        if run != self.run || self.cancel.is_cancelled() {
            return None;
        }
        if matches!(answer, QuickUnlockAnswer::Signed { .. }) {
            self.kept = Some(answer.clone());
        }
        Some(answer)
    }

    /// The signature kept from an earlier run, if any.
    #[must_use]
    pub fn kept(&self) -> Option<QuickUnlockAnswer> {
        self.kept.clone()
    }
}

/// Windows Hello, through `chaveiro-platform`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsHello;

impl HelloKey for hello::HelloCredential {
    fn sign(
        &self,
        challenge: &[u8],
        window: Option<u64>,
        cancel: &HelloCancel,
    ) -> Result<SecretBytes, HelloError> {
        Self::sign(self, challenge, window, cancel)
    }
}

impl HelloSystem for WindowsHello {
    fn open(&self, credential: &str) -> Result<Box<dyn HelloKey>, HelloError> {
        Ok(Box::new(hello::open(credential)?))
    }

    fn create(
        &self,
        credential: &str,
        cancel: &HelloCancel,
    ) -> Result<Box<dyn HelloKey>, HelloError> {
        Ok(Box::new(hello::create(credential, cancel)?))
    }
}

#[cfg(test)]
pub(crate) mod fake;

#[cfg(test)]
mod tests {
    use super::fake::FakeHello;
    use super::*;

    const CREDENTIAL: &str = "chaveiro-quick-unlock-0123456789abcdef";

    fn check(mode: QuickUnlockMode) -> QuickUnlock {
        QuickUnlock { mode, credential: CREDENTIAL.into(), challenge: STANDARD.encode([7_u8; 32]) }
    }

    fn signature_of(answer: &QuickUnlockAnswer) -> Vec<u8> {
        match answer {
            QuickUnlockAnswer::Signed { signature } => STANDARD.decode(signature.expose()).unwrap(),
            other => panic!("(answer): expected a signature | received: {other:?}"),
        }
    }

    #[test]
    fn an_unlock_signs_with_the_key_there_is_over_the_dialog() {
        let hello = FakeHello::with_key(CREDENTIAL);
        let answer = run(&hello, &check(QuickUnlockMode::Unlock), Some(42), &HelloCancel::new());
        assert_eq!(signature_of(&answer).len(), 256, "(signature): expected 256 bytes");
        assert_eq!(hello.counts(), (1, 0), "(unlock): expected (signatures, keys made)");
        assert_eq!(hello.windows(), [Some(42)], "(unlock): expected it signed over the dialog");
    }

    /// The name the daemon puts in the request for the account `0123456789abcdef`, when the
    /// program that resolved its directories read `environment`. The command line resolves
    /// them the same way (`Paths::from_process_environment`), in a shell that may spell the
    /// same override differently.
    fn credential_for(environment: &[(&str, &str)]) -> String {
        use std::ffi::OsString;

        use chaveiro_platform::paths::{Paths, System};

        let paths = Paths::resolve(
            System::Windows,
            &|name| {
                environment.iter().find(|(key, _)| *key == name).map(|(_, v)| OsString::from(v))
            },
            "ana",
        )
        .unwrap();
        chaveiro_core::quick_unlock::credential_name(
            &paths.credential_namespace,
            "0123456789abcdef",
        )
    }

    const WINDOWS_PROFILE: [(&str, &str); 2] = [
        ("APPDATA", r"C:\Users\ana\AppData\Roaming"),
        ("LOCALAPPDATA", r"C:\Users\ana\AppData\Local"),
    ];

    #[test]
    fn the_agent_the_command_line_and_the_dialog_agree_on_the_name_of_a_sandbox() {
        let sandbox = |state: &'static str, prefix: &'static str| {
            let mut environment = WINDOWS_PROFILE.to_vec();
            environment.extend([("CHAVEIRO_STATE_DIR", state), ("CHAVEIRO_PIPE_PREFIX", prefix)]);
            credential_for(&environment)
        };
        // The agent's environment, and a shell that wrote the same directory another way.
        let agent = sandbox(r"C:\Sandbox\State", "qu-e2e");
        let command_line = sandbox("c:/sandbox/state/", "QU-E2E");
        assert_eq!(agent, command_line, "(agent and command line): expected one name");
        assert!(
            agent.starts_with("chaveiro-") && agent.ends_with("-quick-unlock-0123456789abcdef"),
            "(sandbox name): expected chaveiro-<16 hex>-quick-unlock-<id> | received: {agent}"
        );
        assert_ne!(agent, credential_for(&WINDOWS_PROFILE), "(sandbox and real install)");
        assert_eq!(credential_for(&WINDOWS_PROFILE), CREDENTIAL, "(no overrides): legacy name");

        // The dialog opens, and on turning on makes, exactly the name the request carries.
        let hello = FakeHello::with_key(&agent);
        let request = QuickUnlock { credential: agent.clone(), ..check(QuickUnlockMode::Unlock) };
        let answer = run(&hello, &request, None, &HelloCancel::new());
        assert_eq!(signature_of(&answer).len(), 256, "(sandbox key): expected a signature");
        // The real install's key is another credential: the sandbox's dialog never signs it.
        let real = FakeHello::with_key(CREDENTIAL);
        let answer = run(&real, &request, None, &HelloCancel::new());
        assert!(
            matches!(answer, QuickUnlockAnswer::CredentialGone { .. }),
            "(sandbox request, real key only): expected CredentialGone | received: {answer:?}"
        );
        assert_eq!(real.counts(), (0, 0), "(real key): expected it never signed");
    }

    #[test]
    fn an_unlock_without_the_key_says_it_is_gone_and_makes_none() {
        let hello = FakeHello::new();
        let answer = run(&hello, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::CredentialGone {
                reason: "the Windows Hello credential is gone".into()
            },
            "(unlock without a key): answer"
        );
        assert_eq!(hello.counts(), (0, 0), "(unlock without a key): expected nothing asked");
    }

    #[test]
    fn turning_it_on_signs_twice_and_keeps_a_key_that_is_there() {
        let made = FakeHello::new();
        let answer = run(&made, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert_eq!(made.counts(), (2, 1), "(no key): expected one made and two signatures");
        let unlock = run(&made, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
        assert_eq!(signature_of(&unlock), signature_of(&answer), "(unlock after enrolment)");

        let kept = FakeHello::with_key(CREDENTIAL);
        let again = run(&kept, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert!(
            matches!(again, QuickUnlockAnswer::Signed { .. }),
            "(key there): expected a signature | received: {again:?}"
        );
        assert_eq!(kept.counts(), (2, 0), "(key there): expected it kept, not replaced");
    }

    #[test]
    fn a_key_that_signs_differently_each_time_is_refused() {
        let hello = FakeHello::new();
        hello.make_unstable();
        let answer = run(&hello, &check(QuickUnlockMode::Enrol), None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::Failed {
                reason: "(Windows Hello signatures): expected the same signature twice | \
                         received: two different ones"
                    .into()
            },
            "(unstable key): answer"
        );
    }

    #[test]
    fn each_system_error_has_its_answer() {
        let cases = [
            (HelloError::Cancelled, QuickUnlockAnswer::Cancelled),
            (HelloError::PrefersPassword, QuickUnlockAnswer::Cancelled),
            (
                HelloError::Unavailable { reason: "locked".into() },
                QuickUnlockAnswer::Unavailable { reason: "locked".into() },
            ),
            (
                HelloError::Failed { reason: "broken".into() },
                QuickUnlockAnswer::Failed { reason: "broken".into() },
            ),
        ];
        for (error, expected) in cases {
            let hello = FakeHello::with_key(CREDENTIAL);
            hello.fail_next(error.clone());
            let answer = run(&hello, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new());
            assert_eq!(answer, expected, "(system error {error:?})");
        }
    }

    #[test]
    fn a_cancelled_check_asks_nothing_more() {
        let hello = FakeHello::new();
        let cancel = HelloCancel::new();
        cancel.cancel();
        let answer = run(&hello, &check(QuickUnlockMode::Enrol), None, &cancel);
        assert_eq!(answer, QuickUnlockAnswer::Cancelled, "(cancelled check): answer");
        assert_eq!(hello.counts(), (0, 0), "(cancelled check): expected nothing asked");
    }

    #[test]
    fn a_check_the_daemon_runs_is_never_signed_by_the_dialog() {
        let hello = FakeHello::with_key(CREDENTIAL);
        let answer =
            run(&hello, &check(QuickUnlockMode::UnlockInDaemon), None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::Failed {
                reason: "(check): expected one the dialog runs | received: one the daemon runs"
                    .into()
            },
            "(check of the daemon): answer"
        );
        assert_eq!(hello.counts(), (0, 0), "(check of the daemon): expected nothing asked");
    }

    #[test]
    fn a_held_signature_of_the_fake_waits_for_its_cancel() {
        let hello = FakeHello::with_key(CREDENTIAL);
        hello.hold_signatures();
        let cancel = HelloCancel::new();
        let running = std::thread::spawn({
            let (hello, cancel) = (hello.clone(), cancel.clone());
            move || run(&hello, &check(QuickUnlockMode::Unlock), None, &cancel)
        });
        while hello.counts() == (0, 0) {
            std::thread::yield_now();
        }
        assert_eq!(hello.cancelled_while_held(), 0, "(held signature): expected it waiting");
        cancel.cancel();
        let answer = running.join().unwrap_or_else(|_| panic!("(check thread): panicked"));
        assert_eq!(answer, QuickUnlockAnswer::Cancelled, "(cancelled held signature): answer");
        assert_eq!(
            hello.cancelled_while_held(),
            1,
            "(cancelled held signature): expected it counted once as cancelled while held"
        );
    }

    #[test]
    fn a_held_signature_of_the_fake_ends_as_the_user_answers_it() {
        let cases = [
            (Ok(()), true),
            (Err(HelloError::Cancelled), false),
            (Err(HelloError::PrefersPassword), false),
        ];
        for (user_answer, signs) in cases {
            let hello = FakeHello::with_key(CREDENTIAL);
            hello.hold_signatures();
            let running = std::thread::spawn({
                let hello = hello.clone();
                move || run(&hello, &check(QuickUnlockMode::Unlock), None, &HelloCancel::new())
            });
            while hello.counts() == (0, 0) {
                std::thread::yield_now();
            }
            hello.answer_held(user_answer.clone());
            let answer = running.join().unwrap_or_else(|_| panic!("(check thread): panicked"));
            assert_eq!(
                matches!(answer, QuickUnlockAnswer::Signed { .. }),
                signs,
                "(user answered {user_answer:?}): expected signed = {signs} | received: {answer:?}"
            );
            assert_eq!(hello.cancelled_while_held(), 0, "(user answered {user_answer:?})");
        }
    }

    #[test]
    fn a_foreign_credential_or_a_garbled_challenge_is_refused_before_the_system_is_asked() {
        let hello = FakeHello::with_key("someone-elses-key");
        let foreign = QuickUnlock {
            credential: "someone-elses-key".into(),
            ..check(QuickUnlockMode::Unlock)
        };
        let answer = run(&hello, &foreign, None, &HelloCancel::new());
        assert_eq!(
            answer,
            QuickUnlockAnswer::Failed {
                reason: "(credential): expected chaveiro[-<16 hex>]-quick-unlock-<id> | \
                         received: \"someone-elses-key\""
                    .into()
            },
            "(foreign credential): answer"
        );
        let garbled =
            QuickUnlock { challenge: "not base64!".into(), ..check(QuickUnlockMode::Unlock) };
        let answer = run(&hello, &garbled, None, &HelloCancel::new());
        assert!(
            matches!(&answer, QuickUnlockAnswer::Failed { reason } if reason.starts_with("(challenge): expected standard base64")),
            "(garbled challenge): received {answer:?}"
        );
        assert_eq!(hello.counts(), (0, 0), "(refused requests): expected nothing asked");
    }

    #[test]
    fn a_run_given_up_on_or_replaced_changes_nothing_and_a_signature_is_kept() {
        let mut checks = Checks::new();
        assert_eq!(checks.kept(), None, "(no run): expected no signature kept");
        let (first, first_cancel) = checks.start();
        checks.abandon();
        assert!(first_cancel.is_cancelled(), "(abandoned run): expected its call cancelled");
        assert_eq!(
            checks.finished(first, QuickUnlockAnswer::Cancelled),
            None,
            "(abandoned run): expected its result dropped"
        );

        let (second, second_cancel) = checks.start();
        let (third, _) = checks.start();
        assert!(second_cancel.is_cancelled(), "(replaced run): expected its call cancelled");
        let signed = QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) };
        assert_eq!(checks.finished(second, signed.clone()), None, "(replaced run)");
        assert_eq!(checks.kept(), None, "(replaced run's signature): expected it not kept");

        assert_eq!(
            checks.finished(third, signed.clone()),
            Some(signed.clone()),
            "(current run): expected its signature sent"
        );
        assert_eq!(checks.kept(), Some(signed), "(current run): expected its signature kept");
        let (fourth, _) = checks.start();
        let failed = QuickUnlockAnswer::Failed { reason: "no camera".into() };
        assert_eq!(
            checks.finished(fourth, failed.clone()),
            Some(failed),
            "(failed run): expected its failure sent"
        );
        assert!(checks.kept().is_some(), "(failed run): expected the earlier signature kept");
    }

    #[test]
    fn a_run_is_pending_until_its_result_is_back_even_once_given_up_on() {
        let mut checks = Checks::new();
        assert!(!checks.pending(), "(no run): expected nothing pending");
        let (first, _) = checks.start();
        assert!(checks.pending(), "(started run): expected it pending");
        checks.abandon();
        assert!(
            checks.pending(),
            "(abandoned run): expected it pending, as Windows may leave its prompt up"
        );
        assert_eq!(
            checks.finished(first, QuickUnlockAnswer::Cancelled),
            None,
            "(abandoned run returned): expected its result dropped"
        );
        assert!(!checks.pending(), "(abandoned run returned): expected nothing pending");

        let (replaced, _) = checks.start();
        let (current, _) = checks.start();
        assert_eq!(
            checks.finished(replaced, QuickUnlockAnswer::Cancelled),
            None,
            "(replaced run returned): expected its result dropped"
        );
        assert!(checks.pending(), "(replaced run returned): expected the current one pending");
        assert_eq!(
            checks.finished(current, QuickUnlockAnswer::Cancelled),
            Some(QuickUnlockAnswer::Cancelled),
            "(current run returned): expected its result sent"
        );
        assert!(!checks.pending(), "(current run returned): expected nothing pending");
    }

    #[test]
    fn the_signature_travels_as_padded_base64() {
        let secret = encode(&SecretBytes::new(vec![0xff, 0x00]));
        assert_eq!(secret.expose(), "/wA=", "(signature ff 00): expected padded base64");
    }
}
