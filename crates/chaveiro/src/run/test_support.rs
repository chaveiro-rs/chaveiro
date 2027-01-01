// SPDX-License-Identifier: GPL-3.0-or-later

//! The scripted daemon and the fixtures that the tests of more than one group of commands
//! share.

use std::io::{self, Cursor, Read, Write};

use chaveiro_proto::{
    Client, DaemonGaveUp, DaemonStatus, Problem, ProblemKind, Response, SecretText, SshKey,
    SshKeyPolicy, SshKeySource, SshKeyState, TerminalAction, TerminalAnswer, TerminalAsk,
    TerminalSecret, TerminalSubject, VaultState, VaultWritten, write_response, write_terminal_ask,
};

use crate::cli::{Command, PasswordSource};
use crate::render::Style;
use crate::run::{Failure, TerminalAnswerer, execute, write_to_vault};
use crate::test_support::{sample_database, sample_status};

/// A daemon that answers each request with the next prepared response and keeps what
/// it was sent.
pub(super) struct ScriptedDaemon {
    pub(super) answers: Cursor<Vec<u8>>,
    pub(super) received: Vec<u8>,
}

impl ScriptedDaemon {
    pub(super) fn answering(response: &Response) -> Client<Self> {
        Self::answering_each(std::slice::from_ref(response))
    }

    pub(super) fn answering_each(responses: &[Response]) -> Client<Self> {
        let mut answers = Vec::new();
        for response in responses {
            write_response(&mut answers, response).unwrap();
        }
        Client::new(Self { answers: Cursor::new(answers), received: Vec::new() })
    }
}

/// A command as the helpers take it: `&command` for the text, [`in_json`] of it for
/// `--json`, [`in_work`] of it for `--vault work`.
#[derive(Clone, Copy)]
pub(super) struct Typed<'a> {
    pub(super) command: &'a Command,
    pub(super) json: bool,
    pub(super) vault: Option<&'a str>,
}

impl<'a> From<&'a Command> for Typed<'a> {
    fn from(command: &'a Command) -> Self {
        Self { command, json: false, vault: None }
    }
}

pub(super) fn in_json(command: &Command) -> Typed<'_> {
    Typed { command, json: true, vault: None }
}

/// Runs `command` against a daemon that gives `responses` in turn. Returns the result,
/// what the daemon was sent and what the user was told meanwhile.
pub(super) fn converse<'a>(
    command: impl Into<Typed<'a>>,
    responses: &[Response],
) -> (Result<String, Failure>, String, Vec<String>) {
    let Typed { command, json, vault } = command.into();
    let mut client = ScriptedDaemon::answering_each(responses);
    client.name_vault(vault.map(str::to_owned));
    let mut notices = Vec::new();
    let result = execute(
        command,
        json,
        &mut client,
        Style::PLAIN,
        &mut |text| notices.push(text.to_owned()),
        None,
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices)
}

/// Like [`converse`] with a terminal offered, where each ask in `script` is answered
/// with `typed`. Returns also the asks the terminal saw.
pub(super) fn converse_in_terminal(
    command: &Command,
    script: &[Said],
    typed: &str,
) -> (Result<String, Failure>, String, Vec<String>, Vec<TerminalAsk>) {
    let mut answers = Vec::new();
    for said in script {
        match said {
            Said::Response(response) => write_response(&mut answers, response).unwrap(),
            Said::Ask(ask) => write_terminal_ask(&mut answers, ask).unwrap(),
        }
    }
    let mut client =
        Client::new(ScriptedDaemon { answers: Cursor::new(answers), received: Vec::new() });
    let (mut notices, mut asked) = (Vec::new(), Vec::new());
    let mut answer = |ask: &TerminalAsk, _: DaemonGaveUp<'_>| {
        asked.push(ask.clone());
        TerminalAnswer::Secret { secret: SecretText::new(typed.to_owned()) }
    };
    // This user answers at once, so whether the daemon gave up never matters.
    let terminal = TerminalAnswerer { input_pending: &|_| false, answer: &mut answer };
    let result = execute(
        command,
        false,
        &mut client,
        Style::PLAIN,
        &mut |text| notices.push(text.to_owned()),
        Some(terminal),
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices, asked)
}

/// One line from a [`ScriptedDaemon`].
pub(super) enum Said {
    Response(Response),
    Ask(TerminalAsk),
}

pub(super) fn passphrase_ask() -> TerminalAsk {
    TerminalAsk {
        ask: TerminalSecret::Passphrase,
        action: TerminalAction::Unlock,
        subject: TerminalSubject::Other,
        code_source: None,
        rejected: None,
        rejection: None,
        details: Vec::new(),
        detail_messages: Vec::new(),
        vault: None,
        confirm_word: None,
    }
}

pub(super) fn status_with_dialog(prompter_available: bool) -> Response {
    Response::Status(Box::new(DaemonStatus { prompter_available, ..sample_status() }))
}

pub(super) fn database(state: VaultState) -> Response {
    Response::Vault(sample_database(state))
}

pub(super) const NOT_WRITTEN_TO: &str = "(vault ~/work.kdbx): expected a vault chaveiro changes to \
     write to it | received: a KeePass database file";

impl Read for ScriptedDaemon {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.answers.read(buffer)
    }
}

impl Write for ScriptedDaemon {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.received.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn run<'a>(
    command: impl Into<Typed<'a>>,
    response: &Response,
) -> Result<String, Failure> {
    converse(command, std::slice::from_ref(response)).0
}

pub(super) fn sample_key() -> SshKey {
    SshKey {
        name: "work".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        public_key: "ssh-ed25519 AAAA work".into(),
        source: SshKeySource::File,
        state: SshKeyState::Locked,
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "session".into(),
            relock_on: Vec::new(),
            origins: vec!["local".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: None,
        certificate: None,
    }
}

/// A status problem as an agent builds it, of `kind` and about `subject`.
pub(super) fn a_problem(kind: Option<ProblemKind>, subject: &str) -> Problem {
    Problem { explanation: None, kind, subject: subject.into(), message: "not found".into() }
}

/// The passwords a user was asked for: where from, and for which item.
pub(super) type PasswordsRead = Vec<(PasswordSource, String)>;

/// A user who types `typed` whenever a password is read, and the reads it was asked
/// for.
pub(super) struct TypesAPassword {
    pub(super) typed: &'static str,
    pub(super) asked: PasswordsRead,
}

impl TypesAPassword {
    pub(super) fn read(
        &mut self,
        source: PasswordSource,
        item: &str,
    ) -> Result<SecretText, String> {
        self.asked.push((source, item.to_owned()));
        Ok(SecretText::new(self.typed.to_owned()))
    }
}

/// Runs write `command` against a daemon that gives `responses`, with a user who types
/// `correct horse`. Returns the result, what the daemon was sent, what the user was
/// told, and the passwords read.
pub(super) fn converse_write<'a>(
    command: impl Into<Typed<'a>>,
    responses: &[Response],
) -> (Result<String, Failure>, String, Vec<String>, PasswordsRead) {
    let Typed { command, json, vault } = command.into();
    let mut client = ScriptedDaemon::answering_each(responses);
    client.name_vault(vault.map(str::to_owned));
    let mut notices = Vec::new();
    let mut user = TypesAPassword { typed: "correct horse", asked: Vec::new() };
    let result = write_to_vault(
        command,
        json,
        &mut client,
        &mut |source, item| user.read(source, item),
        &mut |_, prompt, _| {
            Err(format!("(test): expected no hidden value read | received: {prompt}"))
        },
        &mut |text| notices.push(text.to_owned()),
        None,
    )
    .map(|text| String::clone(&text));
    (result, String::from_utf8(client.into_inner().received).unwrap(), notices, user.asked)
}

pub(super) fn written(item: &str, sync_problem: Option<&str>) -> Response {
    Response::VaultWritten(VaultWritten {
        item: item.into(),
        item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
        sync_problem: sync_problem.map(str::to_owned),
        deleted_for_good: false,
    })
}
