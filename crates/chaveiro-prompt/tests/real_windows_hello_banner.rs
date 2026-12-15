// SPDX-License-Identifier: GPL-3.0-or-later

//! Shows the real approval dialog with the real Windows Hello, for the person at the keyboard
//! to see what no headless test can: the banner above the Windows Hello prompt, the prompt
//! keeping the keyboard, and the dialog coming back. Never in CI; it needs the keyboard, a
//! screen and Windows Hello set up. Run it from a terminal of your own:
//!
//! ```text
//! $env:CHAVEIRO_TEST_WINDOWS_HELLO = '1'
//! cargo nextest run -p chaveiro-prompt --no-capture -E 'test(real_windows_hello_banner)'
//! ```
//!
//! It makes a test key named in a namespace of its own and deletes it at the end. It starts
//! `chaveiro-prompt` itself, three times, and plays the daemon's part on its pipes: it
//! touches no agent, no config, no vault and no other key.

#![cfg(windows)]
// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::io::{BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::Duration;

use chaveiro_platform::hello::{self, HelloCancel};
use chaveiro_prompt_proto::{
    Decision, PromptResponse, QuickUnlockAnswer, Verdict, read_message, write_message,
};

/// How long to wait for the person at the keyboard to do each step.
const STEP_LIMIT: Duration = Duration::from_secs(180);

/// The program the request says asked, so the banner can be read for it.
const REQUESTER: &str = "banner-check";

/// Deletes the test key when the check ends, however it ends.
struct ForgetOnDrop(String);

impl Drop for ForgetOnDrop {
    fn drop(&mut self) {
        match hello::forget(&self.0) {
            Ok(()) => eprintln!("done: the test key {} is deleted", self.0),
            Err(error) => eprintln!("could not delete the test key {}: {error:?}", self.0),
        }
    }
}

/// A dialog this test started, and the daemon's side of its pipes.
struct Dialog {
    child: Child,
    stdin: ChildStdin,
    responses: Receiver<Result<PromptResponse, String>>,
}

impl Dialog {
    /// Starts `chaveiro-prompt` on the unlock request for `credential`, reading its request
    /// from the pipe as the daemon starts it, so that it waits for a verdict as it does there.
    fn start(credential: &str) -> Self {
        let request = format!(
            r#"{{"version":1,"id":"banner-check","ask":"master-password","subject":{{"type":"vault","account":"you@example.com","server":"vault.example.com"}},"action":{{"type":"unlock"}},"origin":{{"type":"local"}},"process":{{"pid":{pid},"name":"{REQUESTER}","ancestors":[]}},"quick-unlock":{{"mode":"unlock","credential":"{credential}","challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}},"timeout-ms":170000}}"#,
            pid = std::process::id()
        );
        let mut child = Command::new(env!("CARGO_BIN_EXE_chaveiro-prompt"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|error| {
                panic!("(chaveiro-prompt): expected it to start | received: {error}")
            });
        let mut stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        writeln!(stdin, "{request}")
            .and_then(|()| stdin.flush())
            .unwrap_or_else(|error| panic!("(request): expected it written | received: {error}"));
        let (sender, responses) = mpsc::channel();
        thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                let next = read_message::<PromptResponse>(&mut stdout);
                let done = !matches!(next, Ok(Some(_)));
                let item = match next {
                    Ok(Some(response)) => Ok(response),
                    Ok(None) => Err("the dialog closed its output".to_owned()),
                    Err(error) => Err(error.to_string()),
                };
                if sender.send(item).is_err() || done {
                    return;
                }
            }
        });
        Self { child, stdin, responses }
    }

    /// The dialog's next answer, once the person at the keyboard has given it.
    fn next_response(&self, waiting_for: &str) -> PromptResponse {
        match self.responses.recv_timeout(STEP_LIMIT) {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => panic!("({waiting_for}): expected an answer | received: {error}"),
            Err(RecvTimeoutError::Timeout) => {
                panic!("({waiting_for}): expected an answer within {STEP_LIMIT:?} | received: none")
            }
            Err(RecvTimeoutError::Disconnected) => {
                panic!("({waiting_for}): expected an answer | received: the reader stopped")
            }
        }
    }

    /// Tells the dialog what the daemon would.
    fn reply(&mut self, verdict: &Verdict) {
        write_message(&mut self.stdin, verdict)
            .and_then(|()| self.stdin.flush())
            .unwrap_or_else(|error| panic!("(verdict): expected it written | received: {error}"));
    }

    /// Waits for the dialog to exit after an accepted answer.
    fn finish(mut self) {
        let status = self.child.wait().unwrap_or_else(|error| {
            panic!("(chaveiro-prompt): expected it to exit | received: {error}")
        });
        assert!(status.success(), "(chaveiro-prompt exit): expected success | received: {status}");
    }
}

impl Drop for Dialog {
    /// A dialog left over after a failed step is one this test started: close it.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn real_windows_hello_banner_shows_above_the_prompt_and_gives_the_dialog_back() {
    if std::env::var_os("CHAVEIRO_TEST_WINDOWS_HELLO").as_deref() != Some("1".as_ref()) {
        return;
    }
    // A test namespace, which no real chaveiro setup has, so this key is nobody else's. Under
    // nextest Windows Hello refuses any other name, and the dialog accepts this shape.
    let name = format!(
        "{}banner-check-quick-unlock-{:016x}",
        chaveiro_platform::credentials::TEST_NAMESPACE_PREFIX,
        u64::from(std::process::id())
    );
    eprintln!("(setup) approve the Windows Hello prompt that creates the test key {name}");
    hello::create(&name, &HelloCancel::new()).unwrap_or_else(|error| {
        panic!("(create {name}): expected the key made | received: {error:?}")
    });
    let _forget = ForgetOnDrop(name.clone());

    eprintln!(
        "\n(1/3) A chaveiro dialog opens. If it shows a \"Use Windows Hello\" button, press it.\n\
         Check, while Windows Hello is up:\n\
         \x20 - the dialog stays as it is until the Windows Hello prompt appears, then shrinks to a\n\
         \x20   slim strip that reads \"chaveiro \u{b7} Windows Hello unlocks the vault ({REQUESTER})\n\
         \x20   \u{b7} Cancel it to type the password\"\n\
         \x20 - OVERLAP: the prompt does not cover the strip. The whole strip stays in view, at the top\n\
         \x20   of the screen above the prompt (or just below the prompt if the prompt reaches the top)\n\
         \x20 - the strip is on the monitor that has the prompt (try it with the dialog on another monitor)\n\
         \x20 - the strip does not take the keyboard: you can type your PIN, or look at the camera,\n\
         \x20   with no click first\n\
         Then approve Windows Hello."
    );
    let mut dialog = Dialog::start(&name);
    let response = dialog.next_response("approving Windows Hello");
    assert!(
        response.decision == Decision::Approve
            && matches!(response.quick_unlock, Some(QuickUnlockAnswer::Signed { .. })),
        "(approved Windows Hello): expected an approval carrying a signature | received: {:?} / {:?}",
        response.decision,
        response.quick_unlock
    );
    dialog.reply(&Verdict::Accepted);
    dialog.finish();

    eprintln!(
        "\n(2/3) The dialog opens again (press \"Use Windows Hello\" if it shows). When the strip\n\
         shows, press Esc on the Windows Hello prompt (it holds the keyboard and Esc cancels it).\n\
         Check that the dialog comes back where it\n\
         was, as a normal window with a title bar and the password field, and that typing goes into\n\
         the field with no click first. Then press its Deny button."
    );
    let mut dialog = Dialog::start(&name);
    let response = dialog.next_response("cancelling Windows Hello");
    assert!(
        response.decision == Decision::Approve
            && matches!(response.quick_unlock, Some(QuickUnlockAnswer::Cancelled)),
        "(cancelled Windows Hello): expected an approval carrying a cancelled check | received: \
         {:?} / {:?}",
        response.decision,
        response.quick_unlock
    );
    dialog
        .reply(&Verdict::Rejected { message: "Windows Hello was cancelled.".into(), reason: None });
    let response = dialog.next_response("pressing Deny on the restored dialog");
    assert_eq!(
        response.decision,
        Decision::Deny,
        "(Deny on the restored dialog): expected a refusal | received: {:?}",
        response.decision
    );
    dialog.reply(&Verdict::Accepted);
    dialog.finish();

    eprintln!(
        "\n(3/3) The dialog opens once more (press \"Use Windows Hello\" if it shows). When the\n\
         strip shows (and the prompt does not cover it), click the Deny button on the strip itself\n\
         with the mouse. The strip should then read \"Refused. Close the Windows Hello prompt to\n\
         finish.\", stay in view and centered, and the prompt should still be usable (you can still\n\
         type a PIN into it). Press Cancel on the prompt (or close it)."
    );
    let mut dialog = Dialog::start(&name);
    let response = dialog.next_response("clicking Deny on the strip");
    assert_eq!(
        response.decision,
        Decision::Deny,
        "(Deny clicked on the strip): expected a refusal that no Windows Hello answer overrides | \
         received: {:?} with check {:?}",
        response.decision,
        response.quick_unlock
    );
    dialog.reply(&Verdict::Accepted);
    dialog.finish();
    eprintln!("\nAll three steps passed. Tell the reviewer what you saw on screen for each.");
}
