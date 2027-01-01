// SPDX-License-Identifier: GPL-3.0-or-later

//! A prompter with no window: it answers from a script instead of asking anyone.
//!
//! It shows the whole prompter contract in a page of code, and it stands in for the real
//! prompter in the daemon's tests and on machines where an end-to-end test has to run
//! unattended. Do not point a real configuration at it: it approves whatever it is told to.
//!
//! The script is a comma-separated list of steps, one per answer:
//!
//! - `approve`: approve, without a secret
//! - `secret:<text>`: approve with this passphrase or master password
//! - `deny`: deny
//! - `silent`: never answer; wait until the daemon closes the conversation
//! - `timeout`: wait out the request's timeout, then exit without answering
//! - `exit:<code>`: exit with this status without answering
//! - `garbage`: write a line that is not a response
//! - `expect-language:<tag>`: no answer; exit with status 2 unless the daemon passed this
//!   language in `CHAVEIRO_LANGUAGE`
//! - `expect-unset:<name>`: no answer; exit with status 2 if the variable `name` is in the
//!   environment
//! - `expect-env:<name>=<value>`: no answer; exit with status 2 unless the environment
//!   variable `name` holds `value`
//!
//! Each step may end in `+burst` to tick "allow this process", and `+retain=<value>` to
//! pick a retention. `+then-deny` follows the answer at once with a denial, before the
//! daemon's verdict: the user refusing while the daemon is still busy with the answer, as
//! with Touch ID's sheet.
//!
//! A script may hold one list per kind of question, separated by `;` and introduced by
//! `code=`, `master-password=`, `passphrase=` or `confirm=`. A list with no introduction
//! answers every kind that has none of its own: `secret:hunter2;code=secret:123456` types
//! the password into a login and the code into its second step.
//!
//! The script is the first command-line argument, else the `CHAVEIRO_SCRIPTED_PROMPTER`
//! environment variable, else the name of the key in the request. The argument `unread` is
//! no script: the prompter then reads nothing, not even the request, and waits to be
//! stopped.

use std::io::{self, BufReader, Read};
use std::process::ExitCode;
use std::time::Duration;

use chaveiro_prompt_proto::{
    Ask, Decision, PromptRequest, PromptResponse, Secret, Subject, Verdict, read_message,
    write_message,
};

fn main() -> ExitCode {
    if std::env::args().nth(1).is_some_and(|argument| argument == "unread") {
        // Longer than any test waits; a prompter left behind by a failed one ends here.
        std::thread::sleep(Duration::from_secs(20));
        return ExitCode::from(1);
    }
    let mut input = BufReader::new(io::stdin().lock());
    let mut output = io::stdout().lock();

    let request: PromptRequest = match read_message(&mut input) {
        Ok(Some(request)) => request,
        _ => return ExitCode::from(2),
    };
    let script = std::env::args()
        .nth(1)
        .or_else(|| std::env::var("CHAVEIRO_SCRIPTED_PROMPTER").ok())
        .unwrap_or_else(|| match &request.subject {
            Subject::SshKey { name, .. } => name.clone(),
            _ => "deny".to_owned(),
        });

    for step in steps_for(&script, request.ask).split(',') {
        let mut parts = step.split('+');
        let answer = parts.next().unwrap_or_default();
        let mut response = PromptResponse {
            id: request.id.clone(),
            decision: Decision::Approve,
            secret: None,
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        let mut then_deny = false;
        for option in parts {
            match option.split_once('=') {
                Some(("retain", value)) => response.retention = Some(value.to_owned()),
                None if option == "burst" => response.burst = true,
                None if option == "then-deny" => then_deny = true,
                _ => return ExitCode::from(2),
            }
        }
        match answer.split_once(':') {
            None if answer == "approve" => {}
            None if answer == "deny" => response.decision = Decision::Deny,
            None if answer == "silent" => {
                // End of input is the daemon closing the conversation.
                let _ = io::copy(&mut input, &mut io::sink());
                return ExitCode::SUCCESS;
            }
            None if answer == "timeout" => {
                std::thread::sleep(Duration::from_millis(request.timeout_ms));
                return ExitCode::from(1);
            }
            None if answer == "garbage" => {
                use std::io::Write;
                let _ = output.write_all(b"this is not a response\n");
                let _ = output.flush();
                // Stay until the daemon reacts, as a prompter that lost its way would.
                let _ = input.by_ref().bytes().next();
                return ExitCode::from(2);
            }
            Some(("expect-language", tag)) => {
                // Not an answer: a check on what the daemon passed in the environment.
                if std::env::var("CHAVEIRO_LANGUAGE").is_ok_and(|language| language == tag) {
                    continue;
                }
                return ExitCode::from(2);
            }
            Some(("expect-unset", name)) => {
                // Not an answer: a check that the daemon kept a variable from the dialog.
                if std::env::var_os(name).is_none() {
                    continue;
                }
                return ExitCode::from(2);
            }
            Some(("expect-env", assignment)) => {
                // Not an answer: a check on a variable the daemon set for the dialog.
                let (name, expected) = assignment.split_once('=').unwrap_or((assignment, ""));
                if std::env::var(name).is_ok_and(|value| value == expected) {
                    continue;
                }
                return ExitCode::from(2);
            }
            Some(("secret", text)) => response.secret = Some(Secret::new(text.to_owned())),
            Some(("exit", code)) => return ExitCode::from(code.parse::<u8>().unwrap_or(2)),
            _ => return ExitCode::from(2),
        }

        if write_message(&mut output, &response).is_err() {
            return ExitCode::from(2);
        }
        if then_deny {
            let denial = PromptResponse {
                decision: Decision::Deny,
                secret: None,
                retention: None,
                burst: false,
                ..response
            };
            if write_message(&mut output, &denial).is_err() {
                return ExitCode::from(2);
            }
        }
        match read_message::<Verdict>(&mut input) {
            Ok(Some(Verdict::Rejected { .. })) => {}
            Ok(Some(Verdict::Accepted)) => return ExitCode::SUCCESS,
            // Cancelled, end of input or anything unreadable: the conversation is over.
            _ => return ExitCode::from(1),
        }
    }
    // The script ran out while the daemon kept rejecting.
    ExitCode::from(1)
}

/// The list of `script` that answers a question of kind `ask`: the one introduced by its
/// name, else the one with no introduction, else a denial.
fn steps_for(script: &str, ask: Ask) -> &str {
    const KINDS: [(&str, Ask); 4] = [
        ("code=", Ask::Code),
        ("master-password=", Ask::MasterPassword),
        ("passphrase=", Ask::Passphrase),
        ("confirm=", Ask::Confirm),
    ];
    /// A list split into the kind it is introduced for and its steps.
    fn kind_of(list: &str) -> Option<(Ask, &str)> {
        KINDS.iter().find_map(|(introduction, kind)| {
            list.strip_prefix(introduction).map(|steps| (*kind, steps))
        })
    }
    let lists = || script.split(';');
    lists()
        .find_map(|list| kind_of(list).filter(|(kind, _)| *kind == ask).map(|(_, steps)| steps))
        .or_else(|| lists().find(|list| kind_of(list).is_none()))
        .unwrap_or("deny")
}
