// SPDX-License-Identifier: GPL-3.0-or-later

//! Helpers shared by the tests of this crate.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chaveiro_core::engine::Prompter;
use chaveiro_prompt_proto as prompt;
use chaveiro_ssh::agent::{Approver, AskOutcome};

pub(crate) mod freed_memory;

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

    fn runs_quick_unlock(&self) -> bool {
        self.0.lock().unwrap().runs_quick_unlock
    }

    fn shows_quick_unlock_notice(&self) -> bool {
        let state = self.0.lock().unwrap();
        state.runs_quick_unlock || state.shows_quick_unlock_notice
    }

    fn offers_daemon_quick_unlock(&self) -> bool {
        self.0.lock().unwrap().offers_daemon_quick_unlock
    }

    // As the bundled prompter, which shows the vault of a request.
    fn names_vaults(&self) -> bool {
        true
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let while_open = {
            let mut state = self.0.lock().unwrap();
            state.shown.push(request.clone());
            state.while_open.take()
        };
        if let Some(event) = while_open {
            event();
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

/// A directory in the system's temporary one that goes with the value. The name carries the
/// process id and a label, so tests that run side by side do not share one.
pub(crate) struct TestDirectory(PathBuf);

impl TestDirectory {
    pub(crate) fn new(label: &str) -> Self {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-agent-test-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        Self(directory)
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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
        });
        AskOutcome::Answered
    }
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
fn read_head(path: &std::path::Path) -> Vec<u8> {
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
