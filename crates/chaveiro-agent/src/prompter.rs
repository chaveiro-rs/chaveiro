// SPDX-License-Identifier: GPL-3.0-or-later

//! Asking the user, by running the prompter as a child process.
//!
//! The prompter is a separate, short-lived program on purpose: the toolkit and the typed
//! passphrase live in a process that exits as soon as the answer is in, and nothing but
//! the program the daemon itself started can approve a request.

use std::borrow::Cow;
use std::io::{self, PipeReader, PipeWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_core::engine::Prompter;
use chaveiro_i18n::{LANGUAGE_VARIABLE, LanguageCell};
use chaveiro_platform::capture;
use chaveiro_platform::display::{self, DisplayEnvironment};
use chaveiro_platform::process::{ChildProcess, ChildRequest, ChildStdio};
use chaveiro_prompt_proto::{self as proto, PromptRequest, PromptResponse, Verdict};
use chaveiro_proto::WipingBufReader;
use chaveiro_ssh::agent::{Approver, AskOutcome, PrompterSupports};

use crate::diagnostics;
use crate::helpers::HelperGuard;

/// The longest a waiting dialog goes without checking whether its client is still there.
/// The check is all this wait is for: an answer, and a prompter that exits, wake it at
/// once. A client that hangs up closes the dialog this much later at most. Every 50 ms it
/// cost 20 wakeups a second for as long as a dialog stayed open.
const CLIENT_CHECK_EVERY: Duration = Duration::from_millis(250);

/// The shortest wait for the clock, so a wait that falls on the end of the patience does
/// not spin.
const SHORTEST_WAIT: Duration = Duration::from_millis(1);

/// How soon a prompter that answered is first looked at to see whether it exited. It does
/// within a few milliseconds, and the waits double from here up to [`CLIENT_CHECK_EVERY`].
const FIRST_REAP_LOOK: Duration = Duration::from_millis(10);

/// Time a prompter gets, beyond the user's timeout, to start and to exit by itself before
/// it is killed.
const PROCESS_GRACE: Duration = Duration::from_secs(5);

/// How long an answer about the display is reused. Finding the display of a daemon that
/// started before the session runs a program, and both the question "can anyone be
/// asked?" and the dialog that follows it need the answer.
const DISPLAY_FRESHNESS: Duration = Duration::from_secs(5);

/// Says how a prompter gets to the user's display. See [`chaveiro_platform::display`].
pub type DisplayFinder = Box<dyn Fn() -> DisplayEnvironment + Send + Sync>;

/// Runs a prompter program for each question.
pub struct ProcessApprover {
    program: PathBuf,
    arguments: Vec<String>,
    /// See [`ProcessApprover::bundled`].
    bundled: bool,
    /// What the daemon recorded about the program at its start. Without it the program is
    /// started as it is found.
    guard: Option<Arc<HelperGuard>>,
    find_display: DisplayFinder,
    recent_display: Mutex<Option<(Instant, DisplayEnvironment)>>,
    /// The language each dialog is told to speak; see [`ProcessApprover::speaking`].
    language: Arc<LanguageCell>,
    /// Whether captures may show each dialog; see [`ProcessApprover::capturing`].
    screen_capture: Arc<AtomicBool>,
}

impl std::fmt::Debug for ProcessApprover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProcessApprover").field("program", &self.program).finish_non_exhaustive()
    }
}

impl ProcessApprover {
    /// Uses `program` as the prompter, wherever this system can show a window.
    #[must_use]
    pub fn new(program: PathBuf) -> Self {
        Self::with_display(program, Box::new(display::display_environment))
    }

    /// Like [`ProcessApprover::new`], with the search for the user's display replaced.
    #[must_use]
    pub fn with_display(program: PathBuf, find_display: DisplayFinder) -> Self {
        Self {
            program,
            arguments: Vec::new(),
            bundled: false,
            guard: None,
            find_display,
            recent_display: Mutex::new(None),
            language: Arc::new(LanguageCell::default()),
            screen_capture: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Refuses to start the program when it is not what `guard` recorded, and starts the
    /// file the check looked at where the system allows it.
    ///
    /// It applies to the program the configuration names as it does to the bundled one: a
    /// prompter that a program of the user's replaced approves whatever it is asked.
    #[must_use]
    pub fn guarded(mut self, guard: Arc<HelperGuard>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Tells each dialog to speak the language in `language`, read when the dialog starts.
    ///
    /// The dialog could find the system's language itself, but a daemon run by a systemd
    /// user service has no `LANG`, and the configuration may name another language than
    /// the system's: the daemon chose, so the dialog follows.
    #[must_use]
    pub fn speaking(mut self, language: Arc<LanguageCell>) -> Self {
        self.language = language;
        self
    }

    /// Tells each dialog whether screenshots and screen sharing may capture it, from
    /// `allowed`, read when the dialog starts. Without it, they may not.
    ///
    /// The variable is set whatever the agent's own environment holds, so a value the
    /// agent's launcher put there does not reach the dialog.
    #[must_use]
    pub fn capturing(mut self, allowed: Arc<AtomicBool>) -> Self {
        self.screen_capture = allowed;
        self
    }

    /// How a prompter gets to the user's display: the answer of a moment ago, or a new
    /// one. A login or a logout is noticed [`DISPLAY_FRESHNESS`] later at most.
    fn display(&self) -> DisplayEnvironment {
        let mut recent = self.recent_display.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((found_at, display)) = recent.as_ref()
            && found_at.elapsed() < DISPLAY_FRESHNESS
        {
            return display.clone();
        }
        let display = (self.find_display)();
        *recent = Some((Instant::now(), display.clone()));
        display
    }

    /// Says the prompter is the bundled `chaveiro-prompt`, which hardens itself and lives
    /// with the daemon's restricted access lists. On Windows it is then started with them
    /// from its first instant; any other program starts with the user's normal access.
    #[must_use]
    pub fn bundled(mut self) -> Self {
        self.bundled = true;
        self
    }

    /// Passes `arguments` to the prompter on every run.
    #[must_use]
    pub fn with_arguments(mut self, arguments: Vec<String>) -> Self {
        self.arguments = arguments;
        self
    }

    /// The prompter program.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// `request` as this prompter can be sent it.
    ///
    /// The working directory of the requesting process, the certificate of a login and the
    /// action of a password asked for Git are parts that prompters from before they were
    /// added refuse, and a refused request is a denial. The bundled prompter is built with
    /// this daemon, so it knows them; a program the user named is not known to (it may be a
    /// replacement written for the contract as it was), so it gets the request without them
    /// and shows what it always showed. A browser's fill is sent as it is: an approval of it
    /// lasts, so a prompter that cannot show the site has to deny it.
    fn request_for_program<'a>(&self, request: &'a PromptRequest) -> Cow<'a, PromptRequest> {
        let carries_directory =
            request.process.as_ref().is_some_and(|process| process.working_directory.is_some());
        let carries_certificate =
            matches!(request.action, proto::Action::SshLogin { certificate: Some(_), .. });
        let for_git = matches!(request.action, proto::Action::RevealForGit { .. });
        if self.bundled || !(carries_directory || carries_certificate || for_git) {
            return Cow::Borrowed(request);
        }
        let mut withheld = request.clone();
        if let Some(process) = withheld.process.as_mut() {
            process.working_directory = None;
        }
        if let proto::Action::SshLogin { certificate, .. } = &mut withheld.action {
            *certificate = None;
        }
        if for_git {
            withheld.action = proto::Action::Reveal;
        }
        Cow::Owned(withheld)
    }

    /// Whether the dialog `pid` is one to take an answer from: nothing is attached to it.
    /// The bundled dialog hardens itself before it asks anything, which keeps the user's
    /// other programs from attaching afterwards; one that is attached is one that got in
    /// first. A prompter the user named is not hardened by chaveiro and is not asked.
    ///
    /// # Errors
    ///
    /// The reason the answer is refused, after it was written to the audit log.
    fn untraced(&self, pid: u32) -> Result<(), String> {
        let Some(guard) = self.guard.as_ref().filter(|_| self.bundled) else { return Ok(()) };
        let Some(refusal) = guard.trace_refusal(pid) else { return Ok(()) };
        guard.audit_trace_refusal(&refusal);
        Err(format!(
            "(prompter {}): expected an answer from a dialog nothing is attached to | \
             received: {refusal}",
            self.program.display()
        ))
    }

    fn spawn(&self) -> io::Result<RunningPrompter> {
        // Checked first, so a program that changed is refused, and audited, whether or not
        // a display is there.
        let mut checked = match &self.guard {
            Some(guard) => guard.open_for_launch()?,
            None => None,
        };
        let display = self.display();
        // The hardened daemon gives new objects a restricted access list, and the dialog
        // could not open its end of a pipe made that way: this runs at the user's normal
        // access, where `Stdio::piped` at spawn time would not.
        let mut prepare = || {
            let ((child_input, input), (output, child_output)) = (io::pipe()?, io::pipe()?);
            // No console window on Windows: a prompter built as a console program must not
            // flash one before its dialog. A daemon that started before the graphical
            // session tells the prompter where the session is.
            let mut request = ChildRequest::new(&self.program)
                .args(&self.arguments)
                .envs(display.variables().iter().map(|(name, value)| (name, value)))
                .envs([
                    (LANGUAGE_VARIABLE, self.language.get().tag()),
                    (
                        capture::SCREEN_CAPTURE_VARIABLE,
                        capture::variable_value(self.screen_capture.load(Ordering::Relaxed)),
                    ),
                ])
                .stdin(child_input)
                .stdout(child_output)
                .stderr(ChildStdio::inherit());
            if let Some(file) = checked.take() {
                request = request.executing_file(file);
            }
            // The bundled dialog, where the master password is typed, gets the display, the
            // session and the locale, and nothing else that could load code into it. A
            // program of the user's choosing gets the whole environment it may rely on.
            if self.bundled {
                request = request.bundled_helper_environment();
            }
            Ok((request, (input, output)))
        };
        // Either way the request, which holds the dialog's ends of the pipes, is gone when
        // the call returns: the dialog's input ends when ours does.
        let (child, (input, output)) = if self.bundled {
            // The dialog's process and first thread are born with the daemon's restricted
            // access lists, as the window's are, so no program of the user's can open it
            // before it hardens itself.
            chaveiro_platform::process::spawn_restricted_after(prepare)?
        } else {
            // A program of the user's choosing neither hardens itself nor was written for
            // a restricted default list: it starts with the user's normal access.
            chaveiro_platform::process::with_default_access(|| {
                let (request, ours) = prepare()?;
                Ok::<_, io::Error>((request.spawn()?, ours))
            })??
        };
        Ok(RunningPrompter { child, input, output })
    }
}

/// A prompter and our ends of its pipes.
struct RunningPrompter {
    child: ChildProcess,
    input: PipeWriter,
    output: PipeReader,
}

impl Approver for ProcessApprover {
    /// A dialog can be shown when the program is there and the user's display is: always
    /// on Windows and macOS, and elsewhere when the daemon's environment names one or the
    /// session can be found. A program the guard holds from the start is there whatever its
    /// path names now: it runs from the held file.
    fn available(&self) -> Prompter {
        let held = self.guard.as_ref().is_some_and(|guard| guard.holds_descriptor());
        if (held || self.program.is_file()) && self.display().is_present() {
            Prompter::Graphical
        } else {
            Prompter::Unavailable
        }
    }

    /// Only the bundled prompter knows the optional parts: another program would refuse a
    /// request that carries one.
    fn supports(&self) -> PrompterSupports {
        PrompterSupports {
            // The dialog runs Windows Hello on Windows only.
            quick_unlock_check: self.bundled && cfg!(windows),
            // Shown wherever there is quick unlock: the dialog's check, the daemon's own
            // Touch ID, or the TPM PIN it asks on Linux.
            quick_unlock_notice: self.bundled
                && cfg!(any(windows, target_os = "macos", target_os = "linux")),
            // The daemon runs a check itself only where Touch ID is.
            daemon_quick_unlock: self.bundled && cfg!(target_os = "macos"),
            vault_names: self.bundled,
            sign_session: self.bundled,
        }
    }

    fn ask(
        &self,
        request: &PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(PromptResponse) -> Verdict,
    ) -> AskOutcome {
        let started = Instant::now();
        let request = self.request_for_program(request);
        let timeout = Duration::from_millis(request.timeout_ms);
        let RunningPrompter { child, input: stdin, output: stdout } = match self.spawn() {
            Ok(prompter) => prompter,
            Err(error) => {
                let reason = format!(
                    "(prompter {}): expected it to start | received: {error}",
                    self.program.display()
                );
                diagnostics::error(format_args!("{reason}"));
                return AskOutcome::Failed(reason);
            }
        };
        let input = match PrompterInput::over(stdin)
            .and_then(|input| input.send(&*request).map(|()| input))
        {
            Ok(input) => input,
            Err(error) => {
                stop(child);
                return AskOutcome::Failed(format!(
                    "(prompter stdin): expected the request to be sent | received: {error}"
                ));
            }
        };

        let responses = read_responses(stdout);
        let clock = Clock { started, timeout, patience: patience_for(&request) };
        let pid = child.id();
        let outcome =
            converse(&responses, &input, clock, cancelled, respond, &|| self.untraced(pid));
        // Closes stdin after the last verdict, which tells a prompter that is still open to
        // exit.
        drop(input);
        match &outcome {
            AskOutcome::Answered => reap_later(child),
            AskOutcome::TimedOut | AskOutcome::Cancelled => stop(child),
            AskOutcome::Failed(reason) => {
                diagnostics::warning(format_args!("prompter {}: {reason}", self.program.display()));
                stop(child);
            }
        }
        outcome
    }
}

/// What the prompter is sent, written on a thread of its own: a prompter that does not read
/// fills its pipe, and the conversation, which holds the agent's one question at a time, has
/// to go on watching the clock and the client meanwhile.
///
/// The thread closes the prompter's input once this is dropped and everything sent is
/// written. Stopping the prompter ends a write it is blocked in.
struct PrompterInput(Sender<Vec<u8>>);

impl PrompterInput {
    fn over(mut stdin: PipeWriter) -> io::Result<Self> {
        let (sender, lines) = mpsc::channel::<Vec<u8>>();
        thread::Builder::new().name("prompter-writer".to_owned()).spawn(move || {
            for line in lines {
                if stdin.write_all(&line).is_err() {
                    return;
                }
            }
        })?;
        Ok(Self(sender))
    }

    /// Queues `message`, and fails only when it cannot be encoded. One the prompter closed
    /// its input to is dropped: the conversation notices its exit.
    fn send(&self, message: &impl serde::Serialize) -> io::Result<()> {
        let mut line = Vec::new();
        proto::write_message(&mut line, message)?;
        let _ = self.0.send(line);
        Ok(())
    }
}

/// Reads the prompter's responses on a thread, so the conversation can also watch the
/// clock and the client.
fn read_responses(stdout: PipeReader) -> Receiver<io::Result<PromptResponse>> {
    read_responses_scrubbing(stdout, chaveiro_core::secret::scrub_stack)
}

/// [`read_responses`], calling `scrub` on the reader thread after each read.
///
/// An answer carries the master password or a passphrase, and decoding it leaves copies
/// in the dead part of the reader's stack. A finished thread's stack is not wiped either:
/// glibc keeps it for the next thread as it is. So `scrub` runs after every read, from the
/// loop's frame, which leaves the decoding's frames in the wiped area, and the thread has
/// the stack size a scrub needs.
///
/// The answers are buffered by a [`WipingBufReader`], which wipes each line as it is
/// consumed and its whole buffer when the thread ends: a `BufReader` would free its buffer,
/// with the last answers in it, unwiped.
fn read_responses_scrubbing(
    stdout: impl Read + Send + 'static,
    scrub: impl Fn() + Send + 'static,
) -> Receiver<io::Result<PromptResponse>> {
    let (sender, receiver) = mpsc::channel();
    let reader = chaveiro_core::secret::scrubbing_thread("prompter-reader").spawn(move || {
        let mut stdout = WipingBufReader::new(stdout);
        loop {
            let read = proto::read_message::<PromptResponse>(&mut stdout);
            scrub();
            match read {
                Ok(Some(response)) => {
                    if sender.send(Ok(response)).is_err() {
                        return;
                    }
                }
                Ok(None) => return,
                Err(error) => {
                    let _ = sender.send(Err(error));
                    return;
                }
            }
        }
    });
    if let Err(error) = reader {
        // The receiver sees a closed channel and reports the prompter as failed.
        diagnostics::error(format_args!("prompter reader thread did not start: {error}"));
    }
    receiver
}

/// The times one conversation with a prompter is measured against.
#[derive(Debug, Clone, Copy)]
struct Clock {
    /// When the prompter was started.
    started: Instant,
    /// The user's time, the request's `timeout_ms`.
    timeout: Duration,
    /// How long the prompter is waited for before it is stopped: see [`patience_for`].
    patience: Duration,
}

/// How long the daemon waits for a prompter that was sent `request` before it stops it:
/// the user's time and [`PROCESS_GRACE`], and for a quick unlock check the time its dialog
/// may wait on top while the system prompt is up
/// ([`PromptRequest::quick_unlock_extra_ms`]).
fn patience_for(request: &PromptRequest) -> Duration {
    let extra = request.quick_unlock_extra_ms();
    Duration::from_millis(request.timeout_ms.saturating_add(extra)) + PROCESS_GRACE
}

/// How long the conversation waits for the prompter before it looks at the client and the
/// clock: [`CLIENT_CHECK_EVERY`], or less when the patience ends sooner, so a prompter that
/// never answers is stopped when its time is up, not a check later.
fn wait_before_looking(elapsed: Duration, patience: Duration) -> Duration {
    CLIENT_CHECK_EVERY.min(patience.saturating_sub(elapsed)).max(SHORTEST_WAIT)
}

/// The wait after `previous` between looks at a prompter that answered: twice as long, up
/// to [`CLIENT_CHECK_EVERY`].
fn next_reap_wait(previous: Duration) -> Duration {
    previous.saturating_mul(2).min(CLIENT_CHECK_EVERY)
}

fn converse(
    responses: &Receiver<io::Result<PromptResponse>>,
    input: &PrompterInput,
    clock: Clock,
    cancelled: &dyn Fn() -> bool,
    respond: &mut dyn FnMut(PromptResponse) -> Verdict,
    trusted: &dyn Fn() -> Result<(), String>,
) -> AskOutcome {
    let Clock { started, timeout, patience } = clock;
    loop {
        match responses.recv_timeout(wait_before_looking(started.elapsed(), patience)) {
            Ok(Ok(response)) => {
                // Asked here, with the answer in hand and before anything is done with it:
                // this is where the dialog's word starts to count.
                if let Err(reason) = trusted() {
                    return AskOutcome::Failed(reason);
                }
                let verdict = respond(response);
                // A prompter may exit right after its answer; its verdict then has no
                // reader, and that is allowed.
                let _ = input.send(&verdict);
                match verdict {
                    Verdict::Accepted => {
                        // `respond` may have run for long, with the user in front of the
                        // dialog: Touch ID's sheet runs inside it. A refusal made meanwhile
                        // waits in the pipe, and counts: the approval above is withdrawn.
                        if let Ok(Ok(refusal)) = responses.try_recv()
                            && refusal.decision == proto::Decision::Deny
                        {
                            let _ = respond(refusal);
                        }
                        return AskOutcome::Answered;
                    }
                    Verdict::Cancelled => return AskOutcome::Cancelled,
                    Verdict::Rejected { .. } => {}
                }
            }
            Ok(Err(error)) => return AskOutcome::Failed(error.to_string()),
            Err(RecvTimeoutError::Timeout) => {
                if cancelled() {
                    return AskOutcome::Cancelled;
                }
                if started.elapsed() > patience {
                    return AskOutcome::TimedOut;
                }
            }
            // The prompter closed its output without an accepted answer. After the user's
            // time ran out that is how a prompter reports a timeout; before, it broke.
            Err(RecvTimeoutError::Disconnected) => {
                return if started.elapsed() >= timeout {
                    AskOutcome::TimedOut
                } else {
                    AskOutcome::Failed(
                        "(prompter): expected an answer | received: it exited without one"
                            .to_owned(),
                    )
                };
            }
        }
    }
}

/// Kills the prompter and collects it.
fn stop(mut child: ChildProcess) {
    let _ = child.kill();
    let _ = child.wait();
}

/// Lets a prompter that answered exit by itself, off the signing path, and kills it if it
/// lingers.
fn reap_later(mut child: ChildProcess) {
    let reaper = thread::Builder::new().name("prompter-reaper".to_owned()).spawn(move || {
        let deadline = Instant::now() + PROCESS_GRACE;
        let mut wait = FIRST_REAP_LOOK;
        while Instant::now() < deadline {
            if !matches!(child.try_wait(), Ok(None)) {
                return;
            }
            thread::sleep(wait);
            wait = next_reap_wait(wait);
        }
        stop(child);
    });
    if let Err(error) = reaper {
        diagnostics::warning(format_args!("prompter reaper thread did not start: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use chaveiro_i18n::Language;
    use chaveiro_prompt_proto::{Action, Ask, Decision, Origin, Subject};

    use super::*;
    use crate::test_support::scripted_prompter;

    /// Runs the scripted prompter with `script` and returns the outcome and the responses
    /// the agent side saw. The script travels in the request's subject name, which the
    /// scripted prompter reads.
    fn ask_with(
        script: &str,
        timeout_ms: u64,
        cancelled: &dyn Fn() -> bool,
        verdict_for: impl FnMut(&PromptResponse) -> Verdict,
    ) -> (AskOutcome, Vec<(Decision, Option<String>)>) {
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        );
        ask_through(&approver, script, timeout_ms, cancelled, verdict_for)
    }

    /// Like [`ask_with`], through `approver`, about a key named `key_name`.
    fn ask_through(
        approver: &ProcessApprover,
        key_name: &str,
        timeout_ms: u64,
        cancelled: &dyn Fn() -> bool,
        mut verdict_for: impl FnMut(&PromptResponse) -> Verdict,
    ) -> (AskOutcome, Vec<(Decision, Option<String>)>) {
        let script = key_name;
        let request = PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: "42".into(),
            ask: Ask::Passphrase,
            subject: Subject::SshKey {
                name: script.to_owned(),
                fingerprint: "SHA256:test".into(),
                algorithm: "ED25519".into(),
                source: proto::KeySource::File,
            },
            action: Action::SshUnrecognized,
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms,
            sign_session: None,
        };
        let mut seen = Vec::new();
        let outcome = approver.ask(&request, cancelled, &mut |response| {
            assert_eq!(response.id, "42");
            seen.push((
                response.decision,
                response.secret.as_ref().map(|secret| secret.expose().to_owned()),
            ));
            verdict_for(&response)
        });
        (outcome, seen)
    }

    #[test]
    fn answer_is_passed_to_the_agent_and_accepted() {
        let (outcome, seen) = ask_with("secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Approve, Some("hunter2".to_owned()))]);
    }

    /// The agent's judgement of an answer can take long, with the user in front of the
    /// dialog (Touch ID's sheet): a refusal made meanwhile waits in the pipe, and the agent
    /// reads it once the answer was accepted, so it can withdraw the approval.
    #[test]
    fn a_refusal_that_waited_in_the_pipe_behind_an_accepted_answer_reaches_the_agent() {
        let (outcome, seen) = ask_with("approve+then-deny", 10_000, &|| false, |response| {
            if response.decision == Decision::Approve {
                // The sheet: long enough for the prompter's refusal to be read.
                thread::sleep(Duration::from_millis(500));
            }
            Verdict::Accepted
        });

        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(
            seen,
            [(Decision::Approve, None), (Decision::Deny, None)],
            "(answers after a refusal behind an approval): expected the approval, then the refusal"
        );
    }

    #[test]
    fn only_the_bundled_prompter_on_windows_runs_quick_unlock() {
        let configured = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        );
        assert_eq!(
            configured.supports(),
            PrompterSupports::default(),
            "(configured prompter): expected no optional part, so no check"
        );
        let bundled = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .bundled();
        assert_eq!(
            bundled.supports(),
            PrompterSupports {
                quick_unlock_check: cfg!(windows),
                quick_unlock_notice: cfg!(any(windows, target_os = "macos", target_os = "linux")),
                daemon_quick_unlock: cfg!(target_os = "macos"),
                vault_names: true,
                sign_session: true,
            },
            "(bundled prompter): expected the check on Windows only"
        );
    }

    #[test]
    fn bundled_prompter_gets_its_pipes_and_its_answer_is_accepted() {
        // The same exchange over the path that starts the program restricted. This test
        // process is not hardened, so the restriction itself is checked in
        // `chaveiro-platform`; here the pipes made apart from `Command` must still carry
        // the request in and the answer out, and close when the exchange ends.
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .bundled();
        let (outcome, seen) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Approve, Some("hunter2".to_owned()))]);
    }

    /// An approver over a copy of the scripted prompter in `directory`, guarded by what the
    /// copy is now, and the audit log the guard writes to.
    fn guarded_copy_of_the_scripted_prompter(
        directory: &crate::test_support::ScratchDirectory,
    ) -> (ProcessApprover, PathBuf, Arc<crate::helpers::tests::CollectedAudit>) {
        use chaveiro_core::audit::AuditSink;

        use crate::helpers::tests::CollectedAudit;
        use crate::helpers::{HelperGuard, SystemHelperFiles};

        let program = directory.path().join(scripted_prompter().file_name().unwrap());
        std::fs::copy(scripted_prompter(), &program).unwrap();
        let audit = Arc::new(CollectedAudit::default());
        let guard = Arc::new(HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        ));
        let approver = ProcessApprover::with_display(
            program.clone(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .guarded(guard);
        (approver, program, audit)
    }

    /// A guarded copy of the scripted prompter whose attachments `tracing` tells, started
    /// as the bundled dialog when `bundled`.
    fn traced_copy_of_the_scripted_prompter(
        directory: &crate::test_support::ScratchDirectory,
        tracing: &Arc<crate::helpers::tests::FakeProcessTracing>,
        bundled: bool,
    ) -> (ProcessApprover, Arc<crate::helpers::tests::CollectedAudit>) {
        use chaveiro_core::audit::AuditSink;

        use crate::helpers::tests::CollectedAudit;
        use crate::helpers::{HelperGuard, ProcessTracing, SystemHelperFiles};

        let program = directory.path().join(scripted_prompter().file_name().unwrap());
        std::fs::copy(scripted_prompter(), &program).unwrap();
        let audit = Arc::new(CollectedAudit::default());
        let guard = Arc::new(
            HelperGuard::record(
                program.clone(),
                Arc::new(SystemHelperFiles),
                Arc::clone(&audit) as Arc<dyn AuditSink>,
            )
            .with_tracing(Arc::clone(tracing) as Arc<dyn ProcessTracing>),
        );
        let approver =
            ProcessApprover::with_display(program, Box::new(|| DisplayEnvironment::Inherited))
                .guarded(guard);
        (if bundled { approver.bundled() } else { approver }, audit)
    }

    #[test]
    fn an_answer_from_a_dialog_with_a_program_attached_is_refused_and_audited() {
        use crate::helpers::tests::FakeProcessTracing;

        let directory = crate::test_support::ScratchDirectory::created("prompter-traced");
        let tracing = Arc::new(FakeProcessTracing::attached_by(777));
        let (approver, audit) = traced_copy_of_the_scripted_prompter(&directory, &tracing, true);

        let (outcome, seen) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);

        let AskOutcome::Failed(reason) = outcome else {
            panic!("(traced dialog): expected the dialog to fail | received: {outcome:?}");
        };
        assert!(
            reason.ends_with("received: attached to by process 777"),
            "(traced dialog): expected the tracer to be named | received: {reason}"
        );
        assert!(seen.is_empty(), "(traced dialog): expected no answer to count | {seen:?}");
        let events = audit.events();
        assert_eq!(events.len(), 1, "(traced dialog): expected one audit entry | {events:?}");
        assert_eq!(events[0].reason.as_deref(), Some("helper-traced"));
        assert_eq!(events[0].purpose.as_deref(), Some("attached to by process 777"));
        assert_eq!(tracing.asked().len(), 1, "(traced dialog): expected one look");
    }

    #[test]
    fn an_answer_from_a_dialog_whose_attachments_cannot_be_read_is_refused() {
        use crate::helpers::tests::FakeProcessTracing;

        let directory = crate::test_support::ScratchDirectory::created("prompter-unreadable");
        let tracing = Arc::new(FakeProcessTracing::unreadable(io::ErrorKind::PermissionDenied));
        let (approver, audit) = traced_copy_of_the_scripted_prompter(&directory, &tracing, true);

        let (outcome, seen) =
            ask_through(&approver, "approve", 10_000, &|| false, |_| Verdict::Accepted);

        assert!(
            matches!(outcome, AskOutcome::Failed(_)),
            "(unreadable record): expected the dialog to fail | received: {outcome:?}"
        );
        assert!(seen.is_empty(), "(unreadable record): expected no answer to count | {seen:?}");
        assert_eq!(audit.events()[0].reason.as_deref(), Some("helper-unchecked"));
    }

    #[test]
    fn a_dialog_nothing_is_attached_to_answers_and_a_prompter_of_the_user_is_not_asked() {
        use crate::helpers::tests::FakeProcessTracing;

        let directory = crate::test_support::ScratchDirectory::created("prompter-untraced");
        let clean = Arc::new(FakeProcessTracing::nothing_attached());
        let (approver, audit) = traced_copy_of_the_scripted_prompter(&directory, &clean, true);
        let (outcome, seen) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Approve, Some("hunter2".to_owned()))]);
        assert_eq!(audit.events(), [], "(untraced dialog): expected no audit entry");
        assert_eq!(clean.asked().len(), 1);

        // A prompter the user named is not hardened by chaveiro, so what is attached to it
        // says nothing: it is not asked, and a debugger on it does not refuse it.
        let other = crate::test_support::ScratchDirectory::created("prompter-of-the-user");
        let attached = Arc::new(FakeProcessTracing::attached_by(777));
        let (approver, audit) = traced_copy_of_the_scripted_prompter(&other, &attached, false);
        let (outcome, _) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(attached.asked(), [] as [u32; 0], "(prompter of the user): expected no look");
        assert_eq!(audit.events(), []);
    }

    #[test]
    fn a_guarded_prompter_that_is_as_recorded_is_started_and_answers() {
        let directory = crate::test_support::ScratchDirectory::created("prompter-guarded");
        let (approver, _, audit) = guarded_copy_of_the_scripted_prompter(&directory);
        let (outcome, seen) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Approve, Some("hunter2".to_owned()))]);
        assert!(audit.events().is_empty(), "(unchanged prompter): expected no audit entry");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_prompter_whose_path_is_gone_is_available_and_answers_from_the_held_file() {
        let directory = crate::test_support::ScratchDirectory::created("prompter-path-gone");
        let (approver, program, audit) = guarded_copy_of_the_scripted_prompter(&directory);

        std::fs::remove_file(&program).unwrap();
        assert_eq!(
            approver.available(),
            Prompter::Graphical,
            "(dialog removed after the start): expected it to be available from the held file"
        );
        let (outcome, seen) =
            ask_through(&approver, "secret:hunter2", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered, "(dialog removed after the start)");
        assert_eq!(seen, [(Decision::Approve, Some("hunter2".to_owned()))]);
        assert!(audit.events().is_empty(), "(dialog removed): expected no audit entry");
    }

    #[test]
    fn a_prompter_that_changed_since_the_start_is_not_started() {
        let directory = crate::test_support::ScratchDirectory::created("prompter-swapped");
        let (approver, program, audit) = guarded_copy_of_the_scripted_prompter(&directory);

        // Another program under the same name, which would approve anything it is asked.
        std::fs::write(&program, b"a program that approves everything").unwrap();
        let (outcome, seen) =
            ask_through(&approver, "approve", 10_000, &|| false, |_| Verdict::Accepted);
        let AskOutcome::Failed(reason) = outcome else {
            panic!("(swapped prompter): expected the dialog to fail | received: {outcome:?}");
        };
        assert!(
            reason.contains("it changed since the agent started ("),
            "(swapped prompter): expected the reason to say what changed | received: {reason}"
        );
        assert!(seen.is_empty(), "(swapped prompter): expected no answer | received: {seen:?}");
        let events = audit.events();
        assert_eq!(events.len(), 1, "(swapped prompter): expected one audit entry: {events:?}");
        assert_eq!(events[0].reason.as_deref(), Some("helper-changed"));
    }

    /// A request to sign whose process works in a folder.
    fn signature_request_in_a_folder() -> PromptRequest {
        PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: "9".into(),
            ask: Ask::Confirm,
            subject: Subject::SshKey {
                name: "approve".into(),
                fingerprint: "SHA256:test".into(),
                algorithm: "ED25519".into(),
                source: proto::KeySource::File,
            },
            action: Action::SshSignature { namespace: "git".into() },
            origin: Origin::Local,
            process: Some(proto::Process {
                pid: 7,
                name: "ssh-keygen".into(),
                executable: None,
                ancestors: vec!["git".into()],
                working_directory: Some("/home/ana/chaveiro".into()),
            }),
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 10_000,
            sign_session: None,
        }
    }

    #[test]
    fn only_the_bundled_prompter_is_sent_the_working_directory() {
        let request = signature_request_in_a_folder();
        let program = || {
            ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            )
        };

        let bundled = program().bundled();
        let sent = bundled.request_for_program(&request);
        assert!(matches!(sent, Cow::Borrowed(_)), "(bundled): expected the request as it is");
        assert_eq!(sent.process, request.process);

        let named = program();
        let sent = named.request_for_program(&request);
        let process = sent.process.as_ref().unwrap();
        assert_eq!(process.working_directory, None, "(named program): expected no folder");
        // Everything else of the request, the requester's name and its ancestors, is kept.
        assert_eq!((process.pid, process.name.as_str()), (7, "ssh-keygen"));
        assert_eq!(process.ancestors, ["git"]);
        assert_eq!(sent.action, request.action);
        assert_eq!(
            request.process.unwrap().working_directory.as_deref(),
            Some("/home/ana/chaveiro")
        );
    }

    #[test]
    fn only_the_bundled_prompter_is_sent_the_certificate_of_a_login() {
        let mut request = signature_request_in_a_folder();
        request.process.as_mut().unwrap().working_directory = None;
        request.action = Action::SshLogin {
            user: "deploy".into(),
            host: None,
            host_key_fingerprint: None,
            certificate: Some(proto::LoginCertificate {
                key_id: "alice@example.com".into(),
                principals: vec!["alice".into()],
                valid_before: None,
                client_presented: false,
            }),
        };
        let program = || {
            ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            )
        };

        let bundled = program().bundled();
        assert!(
            matches!(bundled.request_for_program(&request), Cow::Borrowed(_)),
            "(bundled): expected the request as it is"
        );

        let named = program();
        let sent = named.request_for_program(&request);
        assert!(
            matches!(&sent.action, Action::SshLogin { certificate: None, user, .. } if user == "deploy"),
            "(named program): expected the login without its certificate | received: {:?}",
            sent.action
        );
        assert!(
            matches!(&request.action, Action::SshLogin { certificate: Some(_), .. }),
            "(the request itself): expected it to keep the certificate"
        );
    }

    #[test]
    fn only_the_bundled_prompter_is_told_that_git_asks() {
        let mut request = signature_request_in_a_folder();
        request.process.as_mut().unwrap().working_directory = None;
        request.action = Action::RevealForGit { address: "https://forge.example".to_owned() };

        let program = || {
            ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            )
        };

        let bundled = program().bundled();
        assert!(matches!(bundled.request_for_program(&request), Cow::Borrowed(_)));
        assert_eq!(program().request_for_program(&request).action, Action::Reveal);

        // An approval of a browser's fill lasts: a prompter that cannot show it denies it.
        request.action = Action::FillInBrowser {
            site: "https://forge.example".to_owned(),
            profile: "Firefox".to_owned(),
            until_locked: true,
        };
        assert!(matches!(program().request_for_program(&request), Cow::Borrowed(_)));
    }

    #[test]
    fn a_request_without_a_folder_is_sent_as_it_is_to_any_prompter() {
        let mut request = signature_request_in_a_folder();
        request.process.as_mut().unwrap().working_directory = None;
        let named = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        );
        assert!(matches!(named.request_for_program(&request), Cow::Borrowed(_)));
        request.process = None;
        assert!(matches!(named.request_for_program(&request), Cow::Borrowed(_)));
    }

    #[test]
    fn a_prompter_reads_a_request_that_carries_the_working_directory() {
        let request = signature_request_in_a_folder();
        for bundled in [false, true] {
            let approver = ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            );
            let approver = if bundled { approver.bundled() } else { approver };
            let mut answers = 0;
            let outcome = approver.ask(&request, &|| false, &mut |_| {
                answers += 1;
                Verdict::Accepted
            });
            assert_eq!(outcome, AskOutcome::Answered, "(bundled {bundled})");
            assert_eq!(answers, 1, "(bundled {bundled}): expected one answer");
        }
    }

    #[test]
    fn rejected_answer_is_asked_again_in_the_same_run() {
        let attempts = Cell::new(0);
        let (outcome, seen) = ask_with("secret:first,secret:second", 10_000, &|| false, |_| {
            attempts.set(attempts.get() + 1);
            if attempts.get() == 1 {
                Verdict::Rejected { message: "Wrong passphrase.".into(), reason: None }
            } else {
                Verdict::Accepted
            }
        });
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(
            seen,
            [
                (Decision::Approve, Some("first".to_owned())),
                (Decision::Approve, Some("second".to_owned()))
            ]
        );
    }

    #[test]
    fn arguments_reach_the_prompter() {
        // The scripted prompter takes its script from its first argument when it has one,
        // so the key name below is not what it follows.
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .with_arguments(vec!["secret:from the argument".to_owned()]);
        let request = PromptRequest {
            version: proto::PROTOCOL_VERSION,
            id: "7".into(),
            ask: Ask::Passphrase,
            subject: Subject::SshKey {
                name: "deny".into(),
                fingerprint: "SHA256:test".into(),
                algorithm: "ED25519".into(),
                source: proto::KeySource::File,
            },
            action: Action::SshUnrecognized,
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 10_000,
            sign_session: None,
        };
        let mut secrets = Vec::new();
        let outcome = approver.ask(&request, &|| false, &mut |response| {
            secrets.push(response.secret.as_ref().map(|secret| secret.expose().to_owned()));
            Verdict::Accepted
        });
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(secrets, [Some("from the argument".to_owned())]);
    }

    #[test]
    fn denial_reaches_the_agent() {
        let (outcome, seen) = ask_with("deny", 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Deny, None)]);
    }

    #[test]
    fn cancelled_verdict_ends_the_conversation() {
        let (outcome, seen) =
            ask_with("secret:a,secret:b", 10_000, &|| false, |_| Verdict::Cancelled);
        assert_eq!(outcome, AskOutcome::Cancelled);
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn prompter_that_stays_silent_is_stopped_when_the_client_leaves() {
        let started = Instant::now();
        let (outcome, seen) =
            ask_with("silent", 60_000, &|| started.elapsed() > Duration::from_millis(200), |_| {
                Verdict::Accepted
            });
        assert_eq!(outcome, AskOutcome::Cancelled);
        assert!(seen.is_empty());
        assert!(started.elapsed() < Duration::from_secs(10), "received: {:?}", started.elapsed());
    }

    /// The agent asks one question at a time: a prompter that leaves a long request in its
    /// pipe must still be stopped when the client leaves.
    #[test]
    fn a_prompter_that_never_reads_a_long_request_is_stopped() {
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .with_arguments(vec!["unread".to_owned()]);
        // Longer than the buffer of a pipe, as a reload dialog with many changes can be.
        let long_name = "x".repeat(1024 * 1024);
        let started = Instant::now();
        let client_left = || started.elapsed() > Duration::from_millis(200);

        let (outcome, _) =
            ask_through(&approver, &long_name, 60_000, &client_left, |_| Verdict::Accepted);

        assert_eq!(
            outcome,
            AskOutcome::Cancelled,
            "(unread request, client gone after 200 ms): expected Cancelled | received: \
             {outcome:?} after {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_waiting_dialog_asks_whether_its_client_is_there_a_few_times_a_second_not_twenty() {
        let started = Instant::now();
        let asked = Cell::new(0_u32);
        let (outcome, _) = ask_with(
            "silent",
            60_000,
            &|| {
                asked.set(asked.get() + 1);
                started.elapsed() > Duration::from_millis(1_000)
            },
            |_| Verdict::Accepted,
        );
        assert_eq!(
            outcome,
            AskOutcome::Cancelled,
            "(silent prompter, client gone after 1 s): expected Cancelled | received: {outcome:?}"
        );
        // One second at CLIENT_CHECK_EVERY is four or five looks; at the old 50 ms, twenty.
        assert!(
            asked.get() <= 10,
            "(client checks in a second of waiting): expected at most 10 | received: {}",
            asked.get()
        );
    }

    #[test]
    fn the_wait_for_the_prompter_ends_at_the_patience_not_a_look_later() {
        let patience = Duration::from_secs(70);
        let ms = Duration::from_millis;
        for (elapsed, expected) in [
            (Duration::ZERO, CLIENT_CHECK_EVERY),
            (Duration::from_secs(30), CLIENT_CHECK_EVERY),
            (patience - ms(250), CLIENT_CHECK_EVERY),
            (patience - ms(100), ms(100)),
            (patience - ms(1), ms(1)),
            (patience, SHORTEST_WAIT),
            (patience + Duration::from_secs(9), SHORTEST_WAIT),
        ] {
            let received = wait_before_looking(elapsed, patience);
            assert_eq!(
                received, expected,
                "(elapsed {elapsed:?} of {patience:?}): expected a wait of {expected:?} before the next look | received: {received:?}"
            );
        }
    }

    #[test]
    fn a_prompter_that_answered_is_looked_at_less_and_less_often() {
        let mut wait = FIRST_REAP_LOOK;
        let mut waits = vec![wait];
        for _ in 0..7 {
            wait = next_reap_wait(wait);
            waits.push(wait);
        }
        let ms = Duration::from_millis;
        let expected = [ms(10), ms(20), ms(40), ms(80), ms(160), ms(250), ms(250), ms(250)];
        assert_eq!(
            waits, expected,
            "(waits between looks at an answered prompter): expected doubling up to 250 ms: {expected:?} | received: {waits:?}"
        );
        let capped = next_reap_wait(Duration::MAX);
        assert_eq!(
            capped, CLIENT_CHECK_EVERY,
            "(longest wait doubled): expected the cap of {CLIENT_CHECK_EVERY:?}, not an overflow | received: {capped:?}"
        );
    }

    #[test]
    fn prompter_that_exits_at_the_timeout_is_a_timeout() {
        // The scripted prompter waits out the request's timeout, then exits unanswered.
        let (outcome, seen) = ask_with("timeout", 300, &|| false, |_| Verdict::Accepted);
        assert_eq!(outcome, AskOutcome::TimedOut);
        assert!(seen.is_empty());
    }

    #[test]
    fn a_quick_unlock_dialog_is_waited_for_longer_while_its_system_prompt_is_up() {
        let mut request = signature_request_in_a_folder();
        assert_eq!(
            patience_for(&request),
            Duration::from_secs(10) + PROCESS_GRACE,
            "(request without a check): expected its timeout and the process grace"
        );
        request.quick_unlock = Some(proto::QuickUnlock {
            mode: proto::QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        });
        assert_eq!(
            patience_for(&request),
            Duration::from_secs(10 + 120) + PROCESS_GRACE,
            "(request with a check): expected {} ms more",
            proto::QUICK_UNLOCK_EXTRA_MS
        );
        // sshd gives a login 120 s: its dialog ends by 110 s, and the prompter 5 s later.
        let login = PromptRequest {
            action: Action::SshLogin {
                user: "git".into(),
                host: Some("github.com".into()),
                host_key_fingerprint: None,
                certificate: None,
            },
            timeout_ms: 90_000,
            ..request.clone()
        };
        assert_eq!(
            patience_for(&login),
            Duration::from_millis(proto::LOGIN_DIALOG_LIMIT_MS) + PROCESS_GRACE,
            "(login with a check): expected the login limit and the process grace"
        );
        request.timeout_ms = u64::MAX;
        assert_eq!(
            patience_for(&request),
            Duration::from_millis(u64::MAX) + PROCESS_GRACE,
            "(longest timeout): expected the sum saturated, not wrapped"
        );
    }

    #[test]
    fn prompter_that_exits_early_or_talks_nonsense_is_a_failure() {
        for script in ["exit:3", "garbage"] {
            let (outcome, seen) = ask_with(script, 10_000, &|| false, |_| Verdict::Accepted);
            assert!(
                matches!(outcome, AskOutcome::Failed(_)),
                "script {script}: received {outcome:?}"
            );
            assert!(seen.is_empty());
        }
    }

    #[test]
    fn missing_program_is_unavailable_and_fails_to_ask() {
        let missing = std::env::temp_dir().join("chaveiro-no-such-prompter");
        let approver = ProcessApprover::with_display(
            missing.clone(),
            Box::new(|| DisplayEnvironment::Inherited),
        );
        assert_eq!(approver.available(), Prompter::Unavailable);
        assert_eq!(approver.program(), missing);
    }

    #[test]
    fn availability_needs_both_a_session_and_the_program() {
        let with_session = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        );
        assert_eq!(with_session.available(), Prompter::Graphical);
        let without_session = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Absent),
        );
        assert_eq!(without_session.available(), Prompter::Unavailable);
    }

    #[test]
    fn default_display_is_there_where_a_window_can_always_open() {
        let approver = ProcessApprover::new(scripted_prompter());
        // Elsewhere it depends on the environment the tests run in; it must not panic.
        let available = approver.available();
        if cfg!(any(windows, target_os = "macos")) {
            assert_eq!(available, Prompter::Graphical);
        }
    }

    #[test]
    fn a_found_display_reaches_the_prompter_in_its_environment() {
        // The scripted prompter takes its script from this variable before it looks at
        // the key's name, so an approval proves the variable arrived.
        let found = DisplayEnvironment::Found(vec![(
            "CHAVEIRO_SCRIPTED_PROMPTER".to_owned(),
            "secret:from-the-environment".to_owned(),
        )]);
        let approver =
            ProcessApprover::with_display(scripted_prompter(), Box::new(move || found.clone()));

        let (outcome, seen) =
            ask_through(&approver, "deny", 10_000, &|| false, |_| Verdict::Accepted);

        assert_eq!(outcome, AskOutcome::Answered);
        assert_eq!(seen, [(Decision::Approve, Some("from-the-environment".to_owned()))]);
    }

    #[test]
    fn the_dialog_is_told_the_language_the_daemon_chose() {
        for language in Language::ALL {
            let chosen = Arc::new(LanguageCell::new(language));
            let approver = ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            )
            .speaking(chosen);

            // The script exits without answering unless the variable holds the tag.
            let script = format!("expect-language:{},approve", language.tag());
            let (outcome, seen) =
                ask_through(&approver, &script, 10_000, &|| false, |_| Verdict::Accepted);

            assert_eq!(outcome, AskOutcome::Answered, "(language {})", language.tag());
            assert_eq!(seen, [(Decision::Approve, None)], "(language {})", language.tag());
        }
    }

    /// Set in the copy of the test binary that plays an agent started with a graphics
    /// variable in its environment.
    #[cfg(unix)]
    const GRAPHICS_VARIABLE_CHILD: &str = "CHAVEIRO_TEST_AGENT_WITH_GRAPHICS_VARIABLE";

    /// A variable Mesa loads its drivers from, which the bundled dialog must not see.
    #[cfg(unix)]
    const GRAPHICS_VARIABLE: &str = "LIBGL_DRIVERS_PATH";

    #[cfg(unix)]
    #[test]
    fn a_bundled_dialog_does_not_see_a_graphics_variable_of_the_agent() {
        if std::env::var_os(GRAPHICS_VARIABLE_CHILD).is_none() {
            // The test runs again in a process whose environment has the variable: setting
            // it in this one would reach every test that runs beside it.
            let name = "a_bundled_dialog_does_not_see_a_graphics_variable_of_the_agent";
            let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
                .env(GRAPHICS_VARIABLE_CHILD, "1")
                .env(GRAPHICS_VARIABLE, "/tmp/chaveiro-test-graphics-drivers")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "(agent with {GRAPHICS_VARIABLE} set): expected its one test to pass | \
                 received: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let script = format!("expect-unset:{GRAPHICS_VARIABLE},approve");
        let program = || {
            ProcessApprover::with_display(
                scripted_prompter(),
                Box::new(|| DisplayEnvironment::Inherited),
            )
        };
        let (outcome, seen) =
            ask_through(&program().bundled(), &script, 10_000, &|| false, |_| Verdict::Accepted);
        assert_eq!(
            outcome,
            AskOutcome::Answered,
            "(bundled dialog of an agent with {GRAPHICS_VARIABLE}): expected the dialog not \
             to see it | received: {outcome:?}"
        );
        assert_eq!(seen, [(Decision::Approve, None)]);

        // A prompter of the user's choosing keeps the whole environment, this one included.
        let (outcome, _) =
            ask_through(&program(), &script, 10_000, &|| false, |_| Verdict::Accepted);
        assert!(
            matches!(outcome, AskOutcome::Failed(_)),
            "(prompter of the user's choosing): expected it to see {GRAPHICS_VARIABLE} and \
             exit unanswered | received: {outcome:?}"
        );
    }

    /// A prompter's output that sends `lines` and then ends, and notes, for every read the
    /// answer reader makes, whether the buffer it reads into still holds `secret`.
    struct SecretWatchingOutput {
        lines: std::collections::VecDeque<Vec<u8>>,
        secret: &'static [u8],
        secret_seen_on_each_read: Arc<Mutex<Vec<bool>>>,
    }

    impl Read for SecretWatchingOutput {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let holds_secret = buffer.windows(self.secret.len()).any(|bytes| bytes == self.secret);
            self.secret_seen_on_each_read.lock().unwrap().push(holds_secret);
            let Some(line) = self.lines.pop_front() else { return Ok(0) };
            buffer[..line.len()].copy_from_slice(&line);
            Ok(line.len())
        }
    }

    #[test]
    fn the_reader_wipes_an_answer_from_its_buffer_once_it_is_read() {
        let answer = PromptResponse {
            id: "42".into(),
            decision: Decision::Approve,
            secret: Some(proto::Secret::new("hunter2".to_owned())),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        let mut line = Vec::new();
        proto::write_message(&mut line, &answer).unwrap();
        let secret_seen_on_each_read = Arc::new(Mutex::new(Vec::new()));
        let output = SecretWatchingOutput {
            lines: [line].into(),
            secret: b"hunter2",
            secret_seen_on_each_read: Arc::clone(&secret_seen_on_each_read),
        };

        let responses = read_responses_scrubbing(output, || {});
        // The channel closes when the reader returns, after the read that found the end.
        let answers: Vec<_> = responses.iter().map(Result::unwrap).collect();

        assert_eq!(answers, [answer], "(answers through the reader): expected the one sent");
        let seen = secret_seen_on_each_read.lock().unwrap().clone();
        assert_eq!(
            seen,
            [false, false],
            "(reader buffer on each read): expected the answer read into a clean buffer, and \
             wiped from it before the next read | received: secret present = {seen:?}"
        );
    }

    /// Set in the copy of the test binary that reads answers with a small `RUST_MIN_STACK`.
    const SMALL_MIN_STACK_READER_CHILD: &str = "CHAVEIRO_TEST_PROMPTER_READER_SMALL_MIN_STACK";

    /// Records the thread each scrub ran on, then runs the real scrub.
    #[derive(Clone, Default)]
    struct RecordingScrub {
        threads: Arc<Mutex<Vec<Option<String>>>>,
    }

    impl RecordingScrub {
        fn scrub(&self) {
            let name = thread::current().name().map(str::to_owned);
            self.threads.lock().unwrap().push(name);
            chaveiro_core::secret::scrub_stack();
        }

        fn threads(&self) -> Vec<Option<String>> {
            self.threads.lock().unwrap().clone()
        }
    }

    #[test]
    fn the_reader_wipes_its_stack_after_each_answer() {
        if std::env::var_os(SMALL_MIN_STACK_READER_CHILD).is_none() {
            // Again in a process with a stack default below the scrub's size: a reader on a
            // thread with std's default stack would overflow there. std reads the variable
            // once per process, so it cannot be set in this one.
            let name = "the_reader_wipes_its_stack_after_each_answer";
            let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
                .env(SMALL_MIN_STACK_READER_CHILD, "1")
                .env("RUST_MIN_STACK", "65536")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed"),
                "(reader with RUST_MIN_STACK=65536): expected its one test to pass | \
                 received: {}\n{stdout}\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let (output, mut input) = io::pipe().unwrap();
        for secret in ["hunter2", "correct horse"] {
            let answer = PromptResponse {
                id: "42".into(),
                decision: Decision::Approve,
                secret: Some(proto::Secret::new(secret.to_owned())),
                retention: None,
                burst: false,
                quick_unlock: None,
                sign_session: false,
            };
            proto::write_message(&mut input, &answer).unwrap();
        }
        drop(input);
        let recording = RecordingScrub::default();
        let scrub = recording.clone();

        let responses = read_responses_scrubbing(output, move || scrub.scrub());
        // The channel closes when the reader returns, after its last scrub.
        let secrets: Vec<Option<String>> = responses
            .iter()
            .map(|response| response.unwrap().secret.map(|secret| secret.expose().to_owned()))
            .collect();

        assert_eq!(
            secrets,
            [Some("hunter2".to_owned()), Some("correct horse".to_owned())],
            "(answers through the reader): expected both secrets in order"
        );
        let scrubbed_on = recording.threads();
        assert_eq!(
            scrubbed_on,
            vec![Some("prompter-reader".to_owned()); 3],
            "(scrubs): expected one on the reader after each answer and one at the end of \
             the stream | received: {scrubbed_on:?}"
        );
    }

    #[test]
    fn the_dialog_is_told_whether_captures_may_show_it_as_it_starts() {
        let allowed = Arc::new(AtomicBool::new(false));
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .bundled()
        .capturing(Arc::clone(&allowed));

        for (setting, value) in [(false, "excluded"), (true, "allowed"), (false, "excluded")] {
            // A reload changes the cell; the next dialog reads it.
            allowed.store(setting, Ordering::Relaxed);
            let script = format!("expect-env:CHAVEIRO_SCREEN_CAPTURE={value},approve");
            let (outcome, _) =
                ask_through(&approver, &script, 10_000, &|| false, |_| Verdict::Accepted);
            assert_eq!(
                outcome,
                AskOutcome::Answered,
                "(allow_screen_capture = {setting}): expected the dialog to be told {value:?} | \
                 received: {outcome:?}"
            );
        }
    }

    #[test]
    fn the_language_is_read_each_time_a_dialog_starts() {
        let chosen = Arc::new(LanguageCell::new(Language::English));
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(|| DisplayEnvironment::Inherited),
        )
        .speaking(Arc::clone(&chosen));
        chosen.set(Language::BrazilianPortuguese);

        let (outcome, _) =
            ask_through(&approver, "expect-language:pt-BR,approve", 10_000, &|| false, |_| {
                Verdict::Accepted
            });

        assert_eq!(outcome, AskOutcome::Answered);
    }

    #[test]
    fn the_display_is_searched_once_for_a_question_and_its_dialog() {
        let searches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&searches);
        let approver = ProcessApprover::with_display(
            scripted_prompter(),
            Box::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                DisplayEnvironment::Found(Vec::new())
            }),
        );

        assert_eq!(approver.available(), Prompter::Graphical);
        let (outcome, _) =
            ask_through(&approver, "approve", 10_000, &|| false, |_| Verdict::Accepted);

        assert_eq!(outcome, AskOutcome::Answered);
        let searched = searches.load(Ordering::SeqCst);
        assert_eq!(searched, 1, "(display searches): expected 1 | received: {searched}");
    }
}
