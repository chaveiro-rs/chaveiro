// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the tests of this crate.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chaveiro_core::engine::Prompter;
pub(crate) use chaveiro_platform::scratch_directory::ScratchDirectory;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, Request, Response};
use chaveiro_ssh::agent::{Approver, AskOutcome, PrompterSupports, Requester};

use crate::control::{Caller, respond};
use crate::daemon::tests::Sandbox;
use crate::daemon::{Daemon, Replacements, StopReason};
use crate::vault::tests::FakeVaultAccount;

pub(crate) mod freed_memory;
pub(crate) mod stack_residue;

/// The passphrase of the encrypted fixture key, `id_ed25519`.
pub(crate) const PASSPHRASE: &str = "correct horse battery staple";

/// One answer of [`ScriptedDialog`].
#[derive(Debug, Clone)]
pub(crate) enum DialogAnswer {
    Approve,
    Secret(&'static str),
    /// What the dialog's Windows Hello check brought back, without a password.
    Check(prompt::QuickUnlockAnswer),
    /// A password, with what the check brought back after it, as turning quick unlock on
    /// sends them.
    SecretWithCheck(&'static str, prompt::QuickUnlockAnswer),
    Deny,
    /// Lets the request time out.
    Silence,
}

#[derive(Default)]
struct ScriptedDialogState {
    answers: VecDeque<DialogAnswer>,
    shown: Vec<prompt::PromptRequest>,
    /// Runs once the next dialog is on screen, before it is answered.
    while_open: Option<Box<dyn FnOnce() + Send>>,
    /// Says it runs the Windows Hello check of quick unlock, as the bundled dialog does.
    runs_quick_unlock: bool,
    /// Says it shows the line about quick unlock without running the check, as the bundled
    /// dialog does on a Mac.
    shows_quick_unlock_notice: bool,
    /// Says it shows the button of a check the daemon runs itself, as the bundled dialog
    /// does on a Mac.
    offers_daemon_quick_unlock: bool,
    /// What the daemon said when it refused an answer, in order: the line a prompter shows
    /// above the password field.
    refusals: Vec<String>,
}

/// The daemon's dialog, answering from a script and keeping what it was shown.
#[derive(Clone, Default)]
pub(crate) struct ScriptedDialog(Arc<Mutex<ScriptedDialogState>>);

impl ScriptedDialog {
    pub(crate) fn answering(answers: &[DialogAnswer]) -> Self {
        let dialog = Self::default();
        dialog.0.lock().unwrap().answers = answers.iter().cloned().collect();
        dialog
    }

    /// From now on, says it runs the Windows Hello check of quick unlock.
    pub(crate) fn running_quick_unlock(self) -> Self {
        self.0.lock().unwrap().runs_quick_unlock = true;
        self
    }

    /// From now on, says it shows the line about quick unlock though it runs no check.
    pub(crate) fn showing_the_quick_unlock_notice(self) -> Self {
        self.0.lock().unwrap().shows_quick_unlock_notice = true;
        self
    }

    /// From now on, says it shows the button of a check the daemon runs (Touch ID), and the
    /// line about quick unlock beside it.
    pub(crate) fn offering_the_daemon_quick_unlock(self) -> Self {
        {
            let mut state = self.0.lock().unwrap();
            state.offers_daemon_quick_unlock = true;
            state.shows_quick_unlock_notice = true;
        }
        self
    }

    pub(crate) fn while_open(&self, event: impl FnOnce() + Send + 'static) {
        self.0.lock().unwrap().while_open = Some(Box::new(event));
    }

    /// Counts the live copies of `secret` while each of the next `dialogs` dialogs is open,
    /// in order. For a request made inside [`freed_memory::following_live_blocks`].
    pub(crate) fn copies_held_while_open(
        &self,
        secret: &'static str,
        dialogs: usize,
    ) -> Arc<Mutex<Vec<usize>>> {
        fn count_in_the_next(
            dialog: &ScriptedDialog,
            secret: &'static str,
            left: usize,
            held: Arc<Mutex<Vec<usize>>>,
        ) {
            if left == 0 {
                return;
            }
            let then = dialog.clone();
            dialog.while_open(move || {
                held.lock().unwrap().push(freed_memory::live_copies(secret.as_bytes()));
                count_in_the_next(&then, secret, left - 1, held);
            });
        }
        let held = Arc::new(Mutex::new(Vec::new()));
        count_in_the_next(self, secret, dialogs, Arc::clone(&held));
        held
    }

    pub(crate) fn shown(&self) -> Vec<prompt::PromptRequest> {
        self.0.lock().unwrap().shown.clone()
    }

    /// The lines the daemon gave when it refused an answer, oldest first.
    pub(crate) fn refusals(&self) -> Vec<String> {
        self.0.lock().unwrap().refusals.clone()
    }
}

impl Approver for ScriptedDialog {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn supports(&self) -> PrompterSupports {
        let state = self.0.lock().unwrap();
        PrompterSupports {
            quick_unlock_check: state.runs_quick_unlock,
            quick_unlock_notice: state.runs_quick_unlock || state.shows_quick_unlock_notice,
            daemon_quick_unlock: state.offers_daemon_quick_unlock,
            // As the bundled prompter, which shows the vault of a request.
            vault_names: true,
            sign_session: false,
        }
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let while_open = {
            let mut state = self.0.lock().unwrap();
            state.shown.push(request.clone());
            state.while_open.take()
        };
        if let Some(event) = while_open {
            event();
            // The real dialog closes once nobody waits for its answer.
            if cancelled() {
                return AskOutcome::Cancelled;
            }
        }
        loop {
            let Some(answer) = self.0.lock().unwrap().answers.pop_front() else {
                return AskOutcome::TimedOut;
            };
            let typed = |secret: &str| Some(prompt::Secret::new(secret.to_owned()));
            let (decision, secret, quick_unlock) = match answer {
                DialogAnswer::Approve => (prompt::Decision::Approve, None, None),
                DialogAnswer::Secret(secret) => (prompt::Decision::Approve, typed(secret), None),
                DialogAnswer::Check(check) => (prompt::Decision::Approve, None, Some(check)),
                DialogAnswer::SecretWithCheck(secret, check) => {
                    (prompt::Decision::Approve, typed(secret), Some(check))
                }
                DialogAnswer::Deny => (prompt::Decision::Deny, None, None),
                DialogAnswer::Silence => return AskOutcome::TimedOut,
            };
            let verdict = respond(prompt::PromptResponse {
                id: request.id.clone(),
                decision,
                secret,
                retention: None,
                burst: false,
                quick_unlock,
                sign_session: false,
            });
            match verdict {
                prompt::Verdict::Accepted => return AskOutcome::Answered,
                prompt::Verdict::Cancelled => return AskOutcome::Cancelled,
                prompt::Verdict::Rejected { message, .. } => {
                    self.0.lock().unwrap().refusals.push(message);
                }
            }
        }
    }
}

/// A yes or no question about the key `name`, which the user has 10 s to answer and which
/// offers nothing optional. A test writes the fields it is about over it.
pub(crate) fn request_about_key(name: &str) -> prompt::PromptRequest {
    prompt::PromptRequest {
        version: prompt::PROTOCOL_VERSION,
        id: "1".to_owned(),
        ask: prompt::Ask::Confirm,
        subject: prompt::Subject::SshKey {
            name: name.to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            algorithm: "ED25519".to_owned(),
            source: prompt::KeySource::File,
        },
        action: prompt::Action::Unlock,
        origin: prompt::Origin::Local,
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
    }
}

/// A client's terminal that approves anything put to it, typing the fixture passphrase.
pub(crate) struct ApprovingTerminal;

impl Approver for ApprovingTerminal {
    fn available(&self) -> Prompter {
        Prompter::Terminal
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        respond(prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Approve,
            secret: Some(prompt::Secret::new(PASSPHRASE.to_owned())),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        });
        AskOutcome::Answered
    }
}

fn still_waiting() -> bool {
    false
}

/// A control client that waits for its answer, offers no terminal, is not the daemon's
/// window and names no vault. A test that needs one of those sets it.
pub(crate) fn client_caller(requester: &Requester) -> Caller<'_> {
    Caller {
        requester,
        hung_up: &still_waiting,
        terminal: None,
        window: false,
        browser: None,
        vault: None,
        audit_vault: None,
    }
}

/// A daemon on `sandbox` that asks through `dialog`.
pub(crate) fn start(sandbox: &Sandbox, dialog: &ScriptedDialog) -> Daemon {
    start_with(sandbox, dialog, Replacements::default())
}

/// [`start`], with the other parts `replacements` stands in for.
pub(crate) fn start_with(
    sandbox: &Sandbox,
    dialog: &ScriptedDialog,
    replacements: Replacements,
) -> Daemon {
    let replacements = Replacements { approver: Some(Box::new(dialog.clone())), ..replacements };
    Daemon::start_replacing(&sandbox.options, replacements).unwrap()
}

/// [`start`], with `account` as the account of the only vault.
pub(crate) fn start_with_account(
    sandbox: &Sandbox,
    dialog: &ScriptedDialog,
    account: FakeVaultAccount,
) -> Daemon {
    let replacements =
        Replacements { vault_account: Some(Box::new(account)), ..Replacements::default() };
    start_with(sandbox, dialog, replacements)
}

/// Stops `daemon` and waits until it is gone.
pub(crate) fn stop(daemon: Daemon) {
    daemon.stopper().stop(StopReason::Requested);
    drop(daemon.wait());
}

/// What `daemon` answers to `request` from [`client_caller`].
pub(crate) fn ask(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    respond(daemon.state(), request, &client_caller(&requester))
}

/// What `daemon` answers to `request` from its own window.
pub(crate) fn ask_from_the_window(daemon: &Daemon, request: &Request) -> Response {
    let requester = Requester::default();
    let caller = Caller { window: true, ..client_caller(&requester) };
    respond(daemon.state(), request, &caller)
}

/// The error `response` is.
pub(crate) fn refusal(response: Response) -> ControlError {
    match response {
        Response::Error(error) => error,
        other => panic!("(response): expected a refusal | received: {other:?}"),
    }
}

/// The gate `daemon` serves the key `name` with.
pub(crate) fn gate_of(daemon: &Daemon, name: &str) -> String {
    let served = daemon.state().agent.statuses();
    served
        .iter()
        .find(|key| key.name == name)
        .map_or_else(|| "(not served)".to_owned(), |key| key.policy.gate.to_string())
}

/// Waits for what another thread does.
pub(crate) fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(
            Instant::now() < deadline,
            "(waiting for {what}): expected it within 20 s | received: not yet"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The text of the sandbox's configuration file as it is now.
pub(crate) fn config_text(sandbox: &Sandbox) -> String {
    std::fs::read_to_string(&sandbox.options.config_file).unwrap()
}

/// The records of the sandbox's audit log, oldest first; none while there is no log.
pub(crate) fn audit_lines(sandbox: &Sandbox) -> Vec<String> {
    let audit = std::fs::read_to_string(sandbox.options.paths.audit_log()).unwrap_or_default();
    audit.lines().map(str::to_owned).collect()
}

/// The [`audit_lines`] that contain `text`.
pub(crate) fn audit_lines_with(sandbox: &Sandbox, text: &str) -> Vec<String> {
    let mut lines = audit_lines(sandbox);
    lines.retain(|line| line.contains(text));
    lines
}

/// The newest of the [`audit_lines`], empty when there is none.
pub(crate) fn last_audit_record(sandbox: &Sandbox) -> String {
    audit_lines(sandbox).pop().unwrap_or_default()
}

/// The `policy` records of the sandbox's audit log, oldest first.
pub(crate) fn policy_audit_lines(sandbox: &Sandbox) -> Vec<String> {
    audit_lines_with(sandbox, r#""action":"policy""#)
}

/// Asserts `response` is an error with `code` and `reason`.
pub(crate) fn expect_error(response: &Response, code: ErrorCode, reason: &str) {
    match response {
        Response::Error(error) => assert_eq!(
            (error.code, error.reason.as_deref()),
            (code, Some(reason)),
            "(error): expected {code:?} with reason {reason} | received: {error:?}"
        ),
        other => panic!("(response): expected an error {code:?} | received: {other:?}"),
    }
}

/// Copies the key fixture `name` of `chaveiro-ssh` into `directory`, readable by its owner
/// only, as the loader requires: a fixture's own mode depends on the checkout (0777 on a
/// Windows drive under WSL).
pub(crate) fn copy_key_fixture(name: &str, directory: &Path) -> PathBuf {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
    let copy = directory.join(name);
    std::fs::copy(fixtures.join(name), &copy).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    copy
}

/// The `scripted_prompter` example, which cargo builds together with the tests.
///
/// Cargo puts examples in an `examples` directory of the profile directory, and test
/// binaries somewhere below that directory, at a depth that changed between cargo
/// versions. So the search walks up from the test binary.
pub(crate) fn scripted_prompter() -> PathBuf {
    let name = if cfg!(windows) { "scripted_prompter.exe" } else { "scripted_prompter" };
    let test_binary = std::env::current_exe().unwrap();
    let found = test_binary
        .ancestors()
        .map(|directory| directory.join("examples").join(name))
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| {
            panic!(
                "(scripted prompter): expected examples/{name} in a directory above {} | received: none",
                test_binary.display()
            )
        });
    // A damaged file (a partial CI cache restore, #63) otherwise fails every dialog test
    // downstream with "the prompter exited without an answer"; name the real cause here.
    let head = read_head(&found);
    assert!(
        is_native_executable(&head),
        "(scripted prompter): expected an ELF, Mach-O or PE executable at {} | received: first bytes {head:02x?}",
        found.display()
    );
    found
}

/// The first four bytes of `path`, or fewer when the file is shorter.
fn read_head(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut head = Vec::with_capacity(4);
    std::fs::File::open(path).and_then(|file| file.take(4).read_to_end(&mut head)).unwrap_or_else(
        |error| {
            panic!("(scripted prompter): expected to read {} | received: {error}", path.display())
        },
    );
    head
}

/// Whether `head` starts like an executable this host's loader accepts: ELF, 64-bit
/// little-endian Mach-O, a universal (fat) Mach-O, or a PE (`MZ`).
fn is_native_executable(head: &[u8]) -> bool {
    const MAGICS: [&[u8]; 4] =
        [b"\x7fELF", &[0xcf, 0xfa, 0xed, 0xfe], &[0xca, 0xfe, 0xba, 0xbe], b"MZ"];
    MAGICS.iter().any(|magic| head.starts_with(magic))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executable_headers_of_every_supported_format_are_accepted() {
        for head in
            [&b"\x7fELF"[..], &[0xcf, 0xfa, 0xed, 0xfe], &[0xca, 0xfe, 0xba, 0xbe], b"MZ\x90\0"]
        {
            assert!(
                is_native_executable(head),
                "expected an executable header | received: {head:02x?}"
            );
        }
    }

    #[test]
    fn empty_truncated_or_text_files_are_not_executables() {
        for head in [&b""[..], b"\x7fEL", b"#!/b", &[0, 0, 0, 0]] {
            assert!(
                !is_native_executable(head),
                "expected a non-executable header | received: {head:02x?}"
            );
        }
    }

    #[test]
    fn the_built_scripted_prompter_is_an_executable() {
        let path = scripted_prompter();
        assert!(is_native_executable(&read_head(&path)), "received: {}", path.display());
    }
}
