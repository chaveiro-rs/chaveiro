// SPDX-License-Identifier: GPL-3.0-or-later

//! Answering the agent's questions in the terminal the command runs in.
//!
//! The agent asks here only when no dialog can open, and only for something typed: a
//! passphrase, the master password, a login code. Each answer is read from the terminal
//! device itself, so a pipe on standard input is never taken for the user, and the
//! secret never shows: only a login code is echoed, since it is short-lived and easy to
//! mistype. An ask that carries a word to type first (a vault source nobody approved)
//! gets that word read, echoed, before the secret; anything else ends the ask unread.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_platform::terminal::{Echo, TerminalDevice, is_read_cancelled, read_line};
use chaveiro_proto::{
    DaemonGaveUp, SecretText, TerminalAction, TerminalAnswer, TerminalAsk, TerminalCodeSource,
    TerminalSecret, TerminalSubject,
};
use zeroize::Zeroizing;

use crate::terminal_detail::{detail_lines, rejection_line};

/// Asks on `device` what the agent wants to know.
pub struct TerminalPrompter<D> {
    device: D,
}

impl<D: TerminalDevice> TerminalPrompter<D> {
    /// Asks on `device`.
    pub const fn new(device: D) -> Self {
        Self { device }
    }

    /// Shows `ask` and reads the answer. End of input (Ctrl+D) and an ask this program
    /// does not understand are refusals.
    ///
    /// While the user types, `gave_up` is checked every [`GAVE_UP_POLL_INTERVAL`] on
    /// another thread. Once it is true the read is cancelled, echo comes back, the user is
    /// told, and the answer is a refusal the agent no longer reads; the agent's own
    /// response then says why it stopped waiting.
    pub fn answer(&mut self, ask: &TerminalAsk, gave_up: DaemonGaveUp<'_>) -> TerminalAnswer {
        if let Some(rejected) = rejection_line(ask) {
            // The answer was typed already; failing to say why it was refused changes
            // nothing about what to do next.
            self.write_line(&rejected);
        }
        // Beside several vaults the dialog names the vault first, as its own line; so does
        // the terminal.
        if let Some(vault) = &ask.vault {
            let vault = without_disguises(vault);
            let _ = self.device.write_text(&tr!("Vault: {vault}\n", vault = vault));
        }
        // Read first, as the dialog shows them: what a typed answer approves. Worded here,
        // in the user's language; the agent's English lines stand in for any it cannot word.
        for line in detail_lines(ask) {
            self.write_line(&line);
        }
        let Some(prompt) = prompt_for(ask) else {
            let _ = self.device.write_text(tr!(
                "The agent asks for something this chaveiro does not know how to ask. \
                 Update chaveiro, or answer in the agent's dialog.\n"
            ));
            return TerminalAnswer::Refused;
        };
        // The step comes after everything the ask says and before the secret is read:
        // nothing typed past it reaches the agent unless the word was typed first.
        if let Some(word) = &ask.confirm_word
            && !self.confirmed(word, gave_up)
        {
            return TerminalAnswer::Refused;
        }
        let echo = if ask.ask == TerminalSecret::Code { Echo::Shown } else { Echo::Hidden };
        let mut line = loop {
            let Some(typed) = self.read_or_refuse(&prompt, echo, gave_up) else {
                return TerminalAnswer::Refused;
            };
            // A new password is typed twice, as the dialog asks for it: a typo in a
            // password nobody has yet would lock the user out.
            if ask.ask != TerminalSecret::NewPassword {
                break typed;
            }
            let Some(again) = self.read_or_refuse(tr!("The same password again: "), echo, gave_up)
            else {
                return TerminalAnswer::Refused;
            };
            if *typed == *again {
                break typed;
            }
            let _ = self.device.write_text(tr!("The two passwords differ. Try again.\n"));
        };
        // Moved, not copied: the line's buffer becomes the answer's, which is wiped when it
        // is dropped.
        TerminalAnswer::Secret { secret: SecretText::new(std::mem::take(&mut *line)) }
    }

    /// Writes `line`, which may hold names other people and programs chose, as one line.
    fn write_line(&mut self, line: &str) {
        let _ = self.device.write_text(&format!("{}\n", without_disguises(line)));
    }

    /// Asks the user to type `word` before the secret, and says whether they did. The word
    /// is shown as they type it: it is no secret, and a hidden line would hide a typo. Any
    /// other line, an empty one included, ends the ask, and so does a blank `word`, which
    /// no typing could tell from pressing Enter.
    fn confirmed(&mut self, word: &str, gave_up: DaemonGaveUp<'_>) -> bool {
        // The word can be a vault's name: what is shown is what has to be typed.
        let word = without_disguises(word);
        let wanted = word.trim();
        if wanted.is_empty() {
            let _ = self.device.write_text(tr!(
                "The agent asks for a step this chaveiro cannot make sense of. Update \
                 chaveiro, or answer in the agent's dialog.\n"
            ));
            return false;
        }
        let prompt = tr!("Type {word} to go on, or press Enter to stop: ", word = wanted);
        let Some(typed) = self.read_or_refuse(&prompt, Echo::Shown, gave_up) else {
            return false;
        };
        if typed.trim().eq_ignore_ascii_case(wanted) {
            return true;
        }
        let _ = self.device.write_text(tr!("Not confirmed. Nothing was sent.\n"));
        false
    }

    /// One line read after `prompt`, or `None` once the user ended input, the agent gave
    /// up, or the terminal failed; the user is told which.
    fn read_or_refuse(
        &mut self,
        prompt: &str,
        echo: Echo,
        gave_up: DaemonGaveUp<'_>,
    ) -> Option<Zeroizing<String>> {
        match self.read_unless_given_up(prompt, echo, gave_up) {
            Err(error) if is_read_cancelled(&error) => {
                let _ = self.device.write_text(tr!(
                    "\nThe agent stopped waiting for this answer. Nothing typed was sent.\n"
                ));
                None
            }
            Ok(Some(line)) => Some(line),
            Ok(None) => {
                let _ = self.device.write_text("\n");
                None
            }
            Err(error) => {
                let _ = self.device.write_text(&format!(
                    "(terminal): expected a line of text | received: {error}\n"
                ));
                None
            }
        }
    }

    /// [`read_line`], cancelled once `gave_up` turns true. A device that cannot be
    /// cancelled is read as before, until the user ends the line.
    fn read_unless_given_up(
        &mut self,
        prompt: &str,
        echo: Echo,
        gave_up: DaemonGaveUp<'_>,
    ) -> io::Result<Option<Zeroizing<String>>> {
        let Ok(canceller) = self.device.read_canceller() else {
            return read_line(&mut self.device, prompt, echo);
        };
        let finished = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !finished.load(Ordering::SeqCst) {
                    if gave_up() {
                        canceller.cancel();
                        return;
                    }
                    thread::sleep(GAVE_UP_POLL_INTERVAL);
                }
            });
            let line = read_line(&mut self.device, prompt, echo);
            finished.store(true, Ordering::SeqCst);
            line
        })
    }
}

/// How often a prompt checks whether the agent stopped waiting for its answer.
pub const GAVE_UP_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// The prompt for `ask`. `None` for a secret of a kind this program does not know, as a
/// newer agent may send: it cannot tell whether the answer may show.
///
/// The names in it come from the vault, where whoever shares an item writes them, and from
/// other programs: without [`without_disguises`] one could repaint the question that the
/// master password answers.
fn prompt_for(ask: &TerminalAsk) -> Option<String> {
    let prompt = match (ask.ask, &ask.subject) {
        (TerminalSecret::Other, _) => return None,
        (TerminalSecret::Passphrase, TerminalSubject::SshKey { name, fingerprint, algorithm }) => {
            tr!(
                "Passphrase for SSH key {name} ({algorithm} {fingerprint}): ",
                name = name,
                algorithm = algorithm,
                fingerprint = fingerprint
            )
        }
        (TerminalSecret::Passphrase, TerminalSubject::Database { path }) => {
            tr!("Password of the export {path}: ", path = path)
        }
        (TerminalSecret::Passphrase, _) => tr!("Passphrase: ").to_owned(),
        (TerminalSecret::MasterPassword, TerminalSubject::Vault { account, server }) => {
            match ask.action {
                TerminalAction::Export => tr!(
                    "Master password for {account} on {server}, to export: ",
                    account = account,
                    server = server
                ),
                TerminalAction::Search => tr!(
                    "Master password for {account} on {server}, to search notes and fields: ",
                    account = account,
                    server = server
                ),
                TerminalAction::Import => tr!(
                    "Master password for {account} on {server}, to import: ",
                    account = account,
                    server = server
                ),
                // The vault asked is the one that vouches, not the one approved.
                TerminalAction::ApproveSource => tr!(
                    "Master password for {account} on {server}, to approve the sources above: ",
                    account = account,
                    server = server
                ),
                _ => tr!(
                    "Master password for {account} on {server}: ",
                    account = account,
                    server = server
                ),
            }
        }
        (TerminalSecret::MasterPassword, TerminalSubject::VaultField { item, field }) => {
            tr!("Master password, to read the {field} of {item}: ", field = field, item = item)
        }
        (
            TerminalSecret::MasterPassword,
            TerminalSubject::OrganizationItem { item, organization },
        ) => match ask.action {
            TerminalAction::Trash => tr!(
                "Master password, to move {item} of {organization} to the trash for all its members: ",
                item = item,
                organization = organization
            ),
            TerminalAction::Restore | TerminalAction::RestoreSshKey => tr!(
                "Master password, to restore {item} of {organization} for all its members: ",
                item = item,
                organization = organization
            ),
            _ => tr!(
                "Master password, to save {item} of {organization} for all its members: ",
                item = item,
                organization = organization
            ),
        },
        (
            TerminalSecret::MasterPassword,
            TerminalSubject::NewOrganizationItem { item, organization, collections },
        ) => tr!(
            "Master password, to save {item} of {organization} in {collections}, for everybody with access to see: ",
            item = item,
            organization = organization,
            collections = collections.join(", ")
        ),
        (TerminalSecret::MasterPassword, TerminalSubject::VaultItem { item }) => match ask.action {
            TerminalAction::Save => tr!("Master password, to save login {item}: ", item = item),
            TerminalAction::SaveSshKey => {
                tr!("Master password, to save SSH key {item}: ", item = item)
            }
            TerminalAction::Trash => {
                tr!("Master password, to move {item} to the trash: ", item = item)
            }
            TerminalAction::Delete => {
                tr!("Master password, to delete {item} for good: ", item = item)
            }
            TerminalAction::SaveItem => tr!("Master password, to save {item}: ", item = item),
            TerminalAction::Restore => {
                tr!("Master password, to restore {item} from the trash: ", item = item)
            }
            TerminalAction::RestoreSshKey => tr!(
                "Master password, to restore SSH key {item} from the trash and serve it again: ",
                item = item
            ),
            TerminalAction::RestoreHistory => {
                tr!("Master password, to restore an earlier version of {item}: ", item = item)
            }
            TerminalAction::RemoveHistory => {
                tr!("Master password, to delete earlier versions of {item} for good: ", item = item)
            }
            _ => tr!("Master password, for {item}: ", item = item),
        },
        (TerminalSecret::MasterPassword, TerminalSubject::Program { program, fields }) => tr!(
            "Master password, to give {program} these values ({fields}): ",
            program = program,
            fields = fields.join("; ")
        ),
        (TerminalSecret::MasterPassword, TerminalSubject::VaultFolder { folder }) => {
            match ask.action {
                TerminalAction::Rename => {
                    tr!("Master password, to rename the folder {folder}: ", folder = folder)
                }
                TerminalAction::Move => {
                    tr!("Master password, to move the folder {folder}: ", folder = folder)
                }
                TerminalAction::Trash => {
                    tr!(
                        "Master password, to move the folder {folder} to the trash: ",
                        folder = folder
                    )
                }
                TerminalAction::Delete => tr!(
                    "Master password, to delete the folder {folder} for good: ",
                    folder = folder
                ),
                TerminalAction::Restore => tr!(
                    "Master password, to restore the folder {folder} from the trash: ",
                    folder = folder
                ),
                _ => tr!("Master password, for the folder {folder}: ", folder = folder),
            }
        }
        (TerminalSecret::MasterPassword, TerminalSubject::Database { path }) => match ask.action {
            TerminalAction::Import => {
                tr!("Master password, to import into {path}: ", path = path)
            }
            TerminalAction::Export => {
                tr!("Master password, to export {path}: ", path = path)
            }
            TerminalAction::Search => {
                tr!("Master password, to search notes and fields of {path}: ", path = path)
            }
            TerminalAction::EmptyTrash => {
                tr!("Master password, to empty the recycle bin of {path} for good: ", path = path)
            }
            TerminalAction::ChangeSettings => {
                tr!("Master password, to loosen the key derivation of {path}: ", path = path)
            }
            _ => tr!("Current master password of {path}: ", path = path),
        },
        (TerminalSecret::MasterPassword, _) => tr!("Master password: ").to_owned(),
        (TerminalSecret::NewPassword, TerminalSubject::Database { path })
            if ask.action == TerminalAction::Export =>
        {
            tr!("Password for the export file {path}: ", path = path)
        }
        (TerminalSecret::NewPassword, TerminalSubject::Database { path }) => {
            tr!("New master password for {path}: ", path = path)
        }
        (TerminalSecret::NewPassword, _) => tr!("New master password: ").to_owned(),
        (TerminalSecret::Code, _) => match &ask.code_source {
            Some(TerminalCodeSource::Authenticator) => {
                tr!("Code from your authenticator app: ").to_owned()
            }
            Some(TerminalCodeSource::Email { address: Some(address) }) => {
                tr!("Code from the email sent to {address}: ", address = address)
            }
            Some(TerminalCodeSource::Email { address: None }) => {
                tr!("Code from the email the server sent: ").to_owned()
            }
            Some(TerminalCodeSource::NewDevice) => {
                tr!("Code from the email the server sent to confirm this device: ").to_owned()
            }
            Some(TerminalCodeSource::YubiKey) => {
                tr!("Touch your YubiKey to type its code: ").to_owned()
            }
            Some(TerminalCodeSource::Other) | None => tr!("Login code: ").to_owned(),
        },
    };
    Some(without_disguises(&prompt))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Condvar, Mutex};

    use chaveiro_i18n::{Language, with_language};
    use chaveiro_platform::terminal::{ReadCanceller, read_cancelled};
    use chaveiro_proto::TerminalDetail;

    use super::*;
    use crate::test_support::ScriptedTerminal;

    /// An agent that keeps waiting for the answer.
    fn still_waiting() -> bool {
        false
    }

    /// A terminal where the user started typing and never pressed Enter: a read waits
    /// until its canceller is called. Records the mode as [`ScriptedTerminal`] does.
    #[derive(Default)]
    struct StalledTerminal {
        cancelled: Arc<(Mutex<bool>, Condvar)>,
        shown: String,
        hidden: bool,
        canceller_armed: bool,
    }

    impl TerminalDevice for StalledTerminal {
        fn write_text(&mut self, text: &str) -> io::Result<()> {
            self.shown.push_str(text);
            Ok(())
        }

        fn hide_input(&mut self) -> io::Result<()> {
            self.hidden = true;
            Ok(())
        }

        fn restore_input(&mut self) -> io::Result<()> {
            self.hidden = false;
            Ok(())
        }

        fn read_input(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            let (flag, wake) = &*self.cancelled;
            let mut cancelled = flag.lock().unwrap();
            while !*cancelled {
                cancelled = wake.wait(cancelled).unwrap();
            }
            Err(read_cancelled())
        }

        fn read_canceller(&mut self) -> io::Result<ReadCanceller> {
            self.canceller_armed = true;
            let cancelled = Arc::clone(&self.cancelled);
            Ok(ReadCanceller::new(move || {
                let (flag, wake) = &*cancelled;
                *flag.lock().unwrap() = true;
                wake.notify_all();
            }))
        }
    }

    #[test]
    fn a_question_the_agent_gave_up_on_stops_waiting_at_the_prompt() {
        let mut prompter = TerminalPrompter::new(StalledTerminal::default());
        // The agent's response arrives a moment after the prompt shows.
        let started = std::time::Instant::now();
        let gave_up = move || started.elapsed() >= Duration::from_millis(150);

        let answer = prompter.answer(&ask(TerminalSecret::Passphrase, work_key()), &gave_up);

        assert_eq!(answer, TerminalAnswer::Refused);
        let device = &prompter.device;
        assert!(device.canceller_armed, "(prompt): expected a canceller armed before the read");
        assert!(!device.hidden, "(after the cancel): expected echo back on | received: hidden");
        assert!(
            device.shown.ends_with(
                "\n\nThe agent stopped waiting for this answer. Nothing typed was sent.\n"
            ),
            "(terminal): expected the prompt to end with why | received: {:?}",
            device.shown
        );
    }

    /// Whoever shares an item names it: an escape sequence in the name repainted the question
    /// that the master password answers.
    #[test]
    fn a_name_cannot_repaint_the_question() {
        let hostile = "Mail\r\u{1b}[2K\u{202e}\nMaster password, to read a note";
        let subject = TerminalSubject::OrganizationItem {
            item: hostile.into(),
            organization: "Acme\u{1b}[1A".into(),
        };
        let asked = TerminalAsk {
            action: TerminalAction::Trash,
            vault: Some("work\u{9b}1A\n".into()),
            details: vec!["Into \u{1b}[2K.".into()],
            rejected: Some("no \u{1b}[2J".into()),
            confirm_word: Some("work\u{202e}".into()),
            ..ask(TerminalSecret::MasterPassword, subject)
        };
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("work\nopen sesame\n"));
        let answer = prompter.answer(&asked, &still_waiting);
        assert!(matches!(answer, TerminalAnswer::Secret { .. }), "received: {answer:?}");
        assert_eq!(
            prompter.device.shown,
            "no [2J\nVault: work1A\nInto [2K.\nType work to go on, or press Enter to stop: \
             Master password, to move Mail[2KMaster password, to read a note of Acme[1A to the \
             trash for all its members: \n"
        );
    }

    #[test]
    fn the_password_prompt_for_a_program_names_it_and_every_value() {
        let asked = ask(
            TerminalSecret::MasterPassword,
            TerminalSubject::Program {
                program: "/usr/bin/gh".into(),
                fields: vec!["A: password of GitHub".into(), "B: TOTP code of AWS".into()],
            },
        );
        assert_eq!(
            with_language(Language::English, || prompt_for(&asked)).as_deref(),
            Some(
                "Master password, to give /usr/bin/gh these values (A: password of GitHub; B: \
                 TOTP code of AWS): "
            )
        );
    }

    fn ask(secret: TerminalSecret, subject: TerminalSubject) -> TerminalAsk {
        TerminalAsk {
            ask: secret,
            action: TerminalAction::Unlock,
            subject,
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        }
    }

    /// A master password for an unapproved vault source, which wants `word` typed first.
    fn unapproved_source_ask(word: &str) -> TerminalAsk {
        TerminalAsk {
            action: TerminalAction::Login,
            details: vec!["Warning: no configuration you approved names this vault.".into()],
            confirm_word: Some(word.to_owned()),
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::Vault {
                    account: "ana@example.com".into(),
                    server: "https://v".into(),
                },
            )
        }
    }

    /// #313: the word is read after what the ask says and before the secret; the word
    /// shows as it is typed and the secret does not.
    #[test]
    fn the_word_is_typed_after_the_warning_and_before_the_secret() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("yes\nhunter2\n"));

        let answer = prompter.answer(&unapproved_source_ask("yes"), &still_waiting);

        assert_eq!(typed_secret(&answer), Some("hunter2"));
        let device = &prompter.device;
        assert_eq!(
            device.shown,
            "Warning: no configuration you approved names this vault.\n\
             Type yes to go on, or press Enter to stop: \
             Master password for ana@example.com on https://v: \n"
        );
        // One read per byte: "yes\n" first, then "hunter2\n".
        let (word_reads, secret_reads) = device.read_while_hidden.split_at("yes\n".len());
        assert!(
            word_reads.iter().all(|hidden| !hidden),
            "(reads of the word): expected echo on | received: {word_reads:?}"
        );
        assert!(
            secret_reads.iter().all(|hidden| *hidden),
            "(reads of the secret): expected echo off | received: {secret_reads:?}"
        );
    }

    /// #313: the step is friction for a person, so the case of the word and the space around
    /// it do not matter; the vault's name is the word beside several vaults.
    #[test]
    fn the_word_is_matched_without_case_or_surrounding_space() {
        for (word, typed) in [("yes", "  YES \n"), ("work", "Work\n")] {
            let mut prompter =
                TerminalPrompter::new(ScriptedTerminal::typing(&format!("{typed}hunter2\n")));
            let answer = prompter.answer(&unapproved_source_ask(word), &still_waiting);
            assert_eq!(
                typed_secret(&answer),
                Some("hunter2"),
                "(word {word:?} typed as {typed:?}): expected the secret read"
            );
        }
    }

    /// #313: nothing but the word goes on. The secret typed behind a wrong word, an empty
    /// line or no line is never read, so it is never sent.
    #[test]
    fn anything_but_the_word_refuses_and_the_secret_is_never_read() {
        let secret = "hunter2\n";
        for typed in ["no\n", "\n", "yes please\n", "ye\n"] {
            let mut prompter =
                TerminalPrompter::new(ScriptedTerminal::typing(&format!("{typed}{secret}")));

            let answer = prompter.answer(&unapproved_source_ask("yes"), &still_waiting);

            assert_eq!(answer, TerminalAnswer::Refused, "(typed {typed:?}): expected a refusal");
            assert_eq!(
                prompter.device.typed.len(),
                secret.len(),
                "(typed {typed:?}): expected the secret left unread"
            );
            assert!(
                !prompter.device.shown.contains("Master password for"),
                "(typed {typed:?}): expected no secret prompt | received: {:?}",
                prompter.device.shown
            );
        }
        // Ctrl+D at the step.
        let mut ended = TerminalPrompter::new(ScriptedTerminal::typing(""));
        assert_eq!(
            ended.answer(&unapproved_source_ask("yes"), &still_waiting),
            TerminalAnswer::Refused,
            "(end of input at the step): expected a refusal"
        );
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("no\nhunter2\n"));
        prompter.answer(&unapproved_source_ask("yes"), &still_waiting);
        assert!(
            prompter.device.shown.ends_with("Not confirmed. Nothing was sent.\n"),
            "(wrong word): expected the user told | received: {:?}",
            prompter.device.shown
        );
    }

    /// #313: a word that is blank cannot be told from pressing Enter, so the ask is
    /// refused before anything is read rather than waved through.
    #[test]
    fn a_blank_word_is_refused_without_reading_anything() {
        for word in ["", "   "] {
            let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("\nhunter2\n"));

            let answer = prompter.answer(&unapproved_source_ask(word), &still_waiting);

            assert_eq!(answer, TerminalAnswer::Refused, "(word {word:?}): expected a refusal");
            assert_eq!(
                prompter.device.typed.len(),
                "\nhunter2\n".len(),
                "(word {word:?}): expected nothing read"
            );
        }
    }

    /// #313: an ask of a kind this program does not know is refused before the step: it
    /// cannot say whether its answer may show, and a step for it is no use.
    #[test]
    fn an_unknown_ask_is_refused_before_it_asks_for_the_word() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("yes\nhunter2\n"));
        let unknown = TerminalAsk {
            confirm_word: Some("yes".into()),
            ..ask(TerminalSecret::Other, TerminalSubject::Other)
        };

        let answer = prompter.answer(&unknown, &still_waiting);

        assert_eq!(answer, TerminalAnswer::Refused);
        assert!(
            !prompter.device.shown.contains("Type yes"),
            "(unknown ask): expected no step | received: {:?}",
            prompter.device.shown
        );
    }

    /// #313: the step names its word in the user's language.
    #[test]
    fn the_step_speaks_the_users_language() {
        let shown = with_language(Language::BrazilianPortuguese, || {
            let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("no\n"));
            prompter.answer(&unapproved_source_ask("yes"), &still_waiting);
            prompter.device.shown
        });
        assert!(
            shown.contains("Digite yes para continuar, ou pressione Enter para parar: ")
                && shown.ends_with("Não confirmado. Nada foi enviado.\n"),
            "(pt-BR): expected the step in Portuguese | received: {shown:?}"
        );
    }

    /// #313: an agent that stops waiting while the user is at the step ends it, as it does
    /// at the secret.
    #[test]
    fn an_agent_that_gave_up_ends_the_step() {
        let mut prompter = TerminalPrompter::new(StalledTerminal::default());
        let started = std::time::Instant::now();
        let gave_up = move || started.elapsed() >= Duration::from_millis(150);

        let answer = prompter.answer(&unapproved_source_ask("yes"), &gave_up);

        assert_eq!(answer, TerminalAnswer::Refused);
        assert!(
            prompter
                .device
                .shown
                .ends_with("The agent stopped waiting for this answer. Nothing typed was sent.\n"),
            "(step): expected the user told why | received: {:?}",
            prompter.device.shown
        );
    }

    fn work_key() -> TerminalSubject {
        TerminalSubject::SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
        }
    }

    fn typed_secret(answer: &TerminalAnswer) -> Option<&str> {
        match answer {
            TerminalAnswer::Secret { secret } => Some(secret.expose()),
            TerminalAnswer::Refused => None,
        }
    }

    #[test]
    fn a_passphrase_is_read_hidden_after_the_reason_the_last_one_failed() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("s3cret\n"));
        let again = TerminalAsk {
            rejected: Some("Wrong passphrase. Try again.".into()),
            rejection: None,
            ..ask(TerminalSecret::Passphrase, work_key())
        };

        let answer = prompter.answer(&again, &still_waiting);

        assert_eq!(typed_secret(&answer), Some("s3cret"));
        let device = &prompter.device;
        assert_eq!(
            device.shown,
            "Wrong passphrase. Try again.\nPassphrase for SSH key work (ED25519 SHA256:abc): \n"
        );
        assert!(
            device.read_while_hidden.iter().all(|hidden| *hidden),
            "(passphrase): expected every read with echo off"
        );
        assert!(!device.hidden, "(after the read): expected echo back on");
    }

    /// #397: the reason the last answer failed is worded in the user's language, and an ask
    /// with the English sentence only (an older agent) still shows that sentence.
    #[test]
    fn the_reason_the_last_answer_failed_is_worded_in_the_users_language() {
        let shown_for = |ask: &TerminalAsk, language| {
            with_language(language, || {
                let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("s3cret\n"));
                prompter.answer(ask, &still_waiting);
                prompter.device.shown
            })
        };
        let new_agent = TerminalAsk {
            rejected: Some("Wrong passphrase. Try again.".into()),
            rejection: Some(chaveiro_proto::Rejection::WrongPassphrase),
            ..ask(TerminalSecret::Passphrase, work_key())
        };
        let old_agent = TerminalAsk { rejection: None, ..new_agent.clone() };

        assert!(
            shown_for(&new_agent, Language::BrazilianPortuguese)
                .starts_with("Frase secreta incorreta. Tente de novo.\n"),
            "(new agent, pt-BR): expected the reason worded in Portuguese"
        );
        assert!(
            shown_for(&new_agent, Language::English).starts_with("Wrong passphrase. Try again.\n"),
            "(new agent, English): expected the agent's own sentence"
        );
        assert!(
            shown_for(&old_agent, Language::BrazilianPortuguese)
                .starts_with("Wrong passphrase. Try again.\n"),
            "(older agent, pt-BR): expected the English sentence it sent, as it came"
        );
    }

    #[test]
    fn a_new_ssh_key_shows_its_policy_before_the_master_password_prompt() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("hunter2\n"));
        let new_key = TerminalAsk {
            action: TerminalAction::SaveSshKey,
            details: vec!["Policy: gate none (looser than the default); retain never".into()],
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::VaultItem { item: "laptop".into() },
            )
        };

        let answer = prompter.answer(&new_key, &still_waiting);

        assert_eq!(typed_secret(&answer), Some("hunter2"));
        assert_eq!(
            prompter.device.shown,
            "Policy: gate none (looser than the default); retain never\nMaster password, to \
             save SSH key laptop: \n"
        );
    }

    #[test]
    fn an_ask_that_names_its_vault_shows_the_vault_first() {
        let unlock = |vault: Option<&str>| TerminalAsk {
            details: vec!["Key file: /home/ana/work.keyx".into()],
            vault: vault.map(str::to_owned),
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::Database { path: "/home/ana/work.kdbx".into() },
            )
        };
        let shown = |ask: &TerminalAsk| {
            let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("hunter2\n"));
            prompter.answer(ask, &still_waiting);
            prompter.device.shown
        };

        assert_eq!(
            shown(&unlock(Some("work"))),
            "Vault: work\nKey file: /home/ana/work.keyx\nCurrent master password of /home/ana/work.kdbx: \n",
            "(unlock beside several vaults): expected the vault line before the rest"
        );
        assert_eq!(
            with_language(Language::BrazilianPortuguese, || shown(&unlock(Some("work")))),
            "Cofre: work\nKey file: /home/ana/work.keyx\nSenha mestra atual de /home/ana/work.kdbx: \n",
            "(pt-BR): expected the dialog's word for vault"
        );
        let only_vault = shown(&unlock(None));
        assert!(
            !only_vault.contains("Vault"),
            "(unlock of the only vault): expected no vault line | received: {only_vault:?}"
        );
    }

    /// #394: the lines of an ask are worded in the user's language when the agent sends
    /// them as messages, and shown as the agent wrote them when it sends English only.
    #[test]
    fn the_details_of_an_ask_speak_the_users_language_when_the_agent_sends_messages() {
        let ask_with = |details: Vec<String>, detail_messages: Vec<TerminalDetail>| TerminalAsk {
            action: TerminalAction::Move,
            details,
            detail_messages,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::VaultItem { item: "GitHub".into() },
            )
        };
        let shown = |ask: &TerminalAsk, language| {
            with_language(language, || {
                let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("hunter2\n"));
                prompter.answer(ask, &still_waiting);
                prompter.device.shown
            })
        };
        let messages = vec![
            TerminalDetail::MoveBetween { from: "home".into(), to: "work".into() },
            TerminalDetail::MergedInto { item: "GitHub (work)".into() },
        ];
        let english: Vec<String> = messages.iter().map(TerminalDetail::english).collect();
        let new_agent = ask_with(english.clone(), messages);
        let old_agent = ask_with(english, Vec::new());

        assert_eq!(
            shown(&new_agent, Language::BrazilianPortuguese),
            "Do cofre \"home\" para o cofre \"work\".\nMesclado no item \"GitHub (work)\".\n\
             Senha mestra, para GitHub: \n",
            "(new agent, pt-BR): expected the lines in Portuguese"
        );
        let in_english = "From vault \"home\" to vault \"work\".\n\
                          Merged into the item \"GitHub (work)\".\n\
                          Master password, for GitHub: \n";
        assert_eq!(shown(&new_agent, Language::English), in_english, "(new agent, English)");
        assert_eq!(
            shown(&old_agent, Language::BrazilianPortuguese),
            "From vault \"home\" to vault \"work\".\nMerged into the item \"GitHub (work)\".\n\
             Senha mestra, para GitHub: \n",
            "(old agent, pt-BR): expected the agent's English lines as they came"
        );
        assert_eq!(shown(&old_agent, Language::English), in_english, "(old agent, English)");
    }

    #[test]
    fn a_login_code_shows_as_it_is_typed_and_names_where_it_comes_from() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("123456\n"));
        let code = TerminalAsk {
            code_source: Some(TerminalCodeSource::Email {
                address: Some("a***@example.com".into()),
            }),
            ..ask(
                TerminalSecret::Code,
                TerminalSubject::Vault {
                    account: "ana@example.com".into(),
                    server: "https://vault.example.com".into(),
                },
            )
        };

        let answer = prompter.answer(&code, &still_waiting);

        assert_eq!(typed_secret(&answer), Some("123456"));
        assert_eq!(prompter.device.shown, "Code from the email sent to a***@example.com: ");
        assert!(prompter.device.read_while_hidden.iter().all(|hidden| !hidden));
    }

    #[test]
    fn end_of_input_or_an_unknown_ask_is_a_refusal() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing(""));
        let answer = prompter.answer(&ask(TerminalSecret::Passphrase, work_key()), &still_waiting);
        assert_eq!(answer, TerminalAnswer::Refused);
        assert!(!prompter.device.hidden);

        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("typed\n"));
        let answer = prompter.answer(&ask(TerminalSecret::Other, work_key()), &still_waiting);
        assert_eq!(answer, TerminalAnswer::Refused);
        assert!(prompter.device.read_while_hidden.is_empty(), "(unknown ask): expected no read");
        assert!(
            prompter.device.shown.contains("Update chaveiro"),
            "received: {}",
            prompter.device.shown
        );
    }

    #[test]
    fn each_question_has_a_prompt_that_says_what_it_is_for() {
        let vault = TerminalSubject::Vault {
            account: "ana@example.com".into(),
            server: "https://vault.example.com".into(),
        };
        let field = TerminalSubject::VaultField { item: "GitHub".into(), field: "password".into() };
        let code = |source| TerminalAsk {
            code_source: source,
            ..ask(TerminalSecret::Code, TerminalSubject::Other)
        };
        let cases = [
            (
                ask(TerminalSecret::MasterPassword, vault),
                "Master password for ana@example.com on https://vault.example.com: ",
            ),
            (
                ask(TerminalSecret::MasterPassword, field),
                "Master password, to read the password of GitHub: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Save,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "GitHub".into() },
                    )
                },
                "Master password, to save login GitHub: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Trash,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "GitHub".into() },
                    )
                },
                "Master password, to move GitHub to the trash: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Trash,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::OrganizationItem {
                            item: "GitHub".into(),
                            organization: "Acme".into(),
                        },
                    )
                },
                "Master password, to move GitHub of Acme to the trash for all its members: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Save,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::OrganizationItem {
                            item: "GitHub".into(),
                            organization: "Acme".into(),
                        },
                    )
                },
                "Master password, to save GitHub of Acme for all its members: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Restore,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::OrganizationItem {
                            item: "GitHub".into(),
                            organization: "Acme".into(),
                        },
                    )
                },
                "Master password, to restore GitHub of Acme for all its members: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Save,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::NewOrganizationItem {
                            item: "GitHub".into(),
                            organization: "Acme".into(),
                            collections: vec!["Ops".into(), "Shared".into()],
                        },
                    )
                },
                "Master password, to save GitHub of Acme in Ops, Shared, for everybody with access to see: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Delete,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "GitHub".into() },
                    )
                },
                "Master password, to delete GitHub for good: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::Restore,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "GitHub".into() },
                    )
                },
                "Master password, to restore GitHub from the trash: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::RestoreSshKey,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "deploy".into() },
                    )
                },
                "Master password, to restore SSH key deploy from the trash and serve it again: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::SaveItem,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "Visa".into() },
                    )
                },
                "Master password, to save Visa: ",
            ),
            (
                TerminalAsk {
                    action: TerminalAction::SaveSshKey,
                    ..ask(
                        TerminalSecret::MasterPassword,
                        TerminalSubject::VaultItem { item: "laptop".into() },
                    )
                },
                "Master password, to save SSH key laptop: ",
            ),
            (ask(TerminalSecret::MasterPassword, TerminalSubject::Other), "Master password: "),
            (ask(TerminalSecret::Passphrase, TerminalSubject::Other), "Passphrase: "),
            (code(Some(TerminalCodeSource::Authenticator)), "Code from your authenticator app: "),
            (
                code(Some(TerminalCodeSource::Email { address: None })),
                "Code from the email the server sent: ",
            ),
            (
                code(Some(TerminalCodeSource::NewDevice)),
                "Code from the email the server sent to confirm this device: ",
            ),
            (code(Some(TerminalCodeSource::YubiKey)), "Touch your YubiKey to type its code: "),
            (code(None), "Login code: "),
        ];
        for (asked, expected) in cases {
            assert_eq!(prompt_for(&asked).as_deref(), Some(expected), "received for {asked:?}");
        }
    }

    #[test]
    fn the_prompts_read_in_each_language_around_the_name_of_what_they_ask_for() {
        let item = |action| TerminalAsk {
            action,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::VaultItem { item: "GitHub".into() },
            )
        };
        let email = TerminalAsk {
            code_source: Some(TerminalCodeSource::Email {
                address: Some("a***@example.com".into()),
            }),
            ..ask(TerminalSecret::Code, TerminalSubject::Other)
        };
        let asks = [
            (ask(TerminalSecret::Passphrase, work_key()), "work"),
            (ask(TerminalSecret::Passphrase, work_key()), "SHA256:abc"),
            (item(TerminalAction::Save), "GitHub"),
            (item(TerminalAction::Trash), "GitHub"),
            (item(TerminalAction::Delete), "GitHub"),
            (item(TerminalAction::Restore), "GitHub"),
            (item(TerminalAction::SaveSshKey), "GitHub"),
            (email, "a***@example.com"),
            (ask(TerminalSecret::MasterPassword, TerminalSubject::Other), ": "),
        ];
        for (asked, name) in asks {
            let english =
                with_language(Language::English, || prompt_for(&asked)).unwrap_or_default();
            for language in Language::ALL {
                let prompt = with_language(language, || prompt_for(&asked)).unwrap_or_default();
                assert!(
                    prompt.contains(name) && prompt.ends_with(": ") && !prompt.contains('{'),
                    "({tag}): expected a prompt ending in \": \" with {name:?} filled | received: {prompt:?}",
                    tag = language.tag()
                );
                assert!(
                    language == Language::English || prompt != english,
                    "({tag}): expected words that differ from English | received: {prompt:?}",
                    tag = language.tag()
                );
            }
        }
        let portuguese = with_language(Language::BrazilianPortuguese, || {
            prompt_for(&item(TerminalAction::Trash))
        });
        assert_eq!(portuguese.as_deref(), Some("Senha mestra, para mover GitHub para a lixeira: "));
        let deleted = with_language(Language::BrazilianPortuguese, || {
            prompt_for(&item(TerminalAction::Delete))
        });
        assert_eq!(
            deleted.as_deref(),
            Some("Senha mestra, para apagar GitHub de vez: "),
            "(delete prompt, pt-BR): expected the deletion in words"
        );
    }

    #[test]
    fn the_prompt_for_an_approval_names_the_vault_that_vouches_in_each_language() {
        let asked = TerminalAsk {
            action: TerminalAction::ApproveSource,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::Vault {
                    account: "ana@example.com".into(),
                    server: "vault.example.com".into(),
                },
            )
        };
        assert_eq!(
            with_language(Language::English, || prompt_for(&asked)).as_deref(),
            Some(
                "Master password for ana@example.com on vault.example.com, to approve the \
                 sources above: "
            )
        );
        for language in Language::ALL {
            let prompt = with_language(language, || prompt_for(&asked)).unwrap_or_default();
            assert!(
                prompt.contains("ana@example.com")
                    && prompt.contains("vault.example.com")
                    && prompt.ends_with(": ")
                    && !prompt.contains('{'),
                "({tag}): expected the account and server in a prompt ending in \": \" | \
                 received: {prompt:?}",
                tag = language.tag()
            );
        }
    }

    #[test]
    fn the_prompts_for_a_folder_write_name_the_folder_in_each_language() {
        let folder = |action| TerminalAsk {
            action,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::VaultFolder { folder: "Work/Bank".into() },
            )
        };
        let english = [
            (TerminalAction::Rename, "Master password, to rename the folder Work/Bank: "),
            (TerminalAction::Move, "Master password, to move the folder Work/Bank: "),
            (TerminalAction::Trash, "Master password, to move the folder Work/Bank to the trash: "),
            (TerminalAction::Delete, "Master password, to delete the folder Work/Bank for good: "),
            (
                TerminalAction::Restore,
                "Master password, to restore the folder Work/Bank from the trash: ",
            ),
            (TerminalAction::Unlock, "Master password, for the folder Work/Bank: "),
        ];
        for (action, expected) in english {
            let asked = folder(action);
            assert_eq!(
                with_language(Language::English, || prompt_for(&asked)).as_deref(),
                Some(expected),
                "(prompt for {action:?})"
            );
            for language in Language::ALL {
                let prompt = with_language(language, || prompt_for(&asked)).unwrap_or_default();
                assert!(
                    prompt.contains("Work/Bank") && prompt.ends_with(": ") && !prompt.contains('{'),
                    "({tag}): expected a prompt ending in \": \" with the folder filled | \
                     received: {prompt:?}",
                    tag = language.tag()
                );
                assert!(
                    language == Language::English || prompt != expected,
                    "({tag}): expected words that differ from English | received: {prompt:?}",
                    tag = language.tag()
                );
            }
        }
    }

    #[test]
    fn the_prompts_for_a_history_write_name_the_item_in_each_language() {
        let history = |action| TerminalAsk {
            action,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::VaultItem { item: "GitHub".into() },
            )
        };
        for (action, expected) in [
            (
                TerminalAction::RestoreHistory,
                "Master password, to restore an earlier version of GitHub: ",
            ),
            (
                TerminalAction::RemoveHistory,
                "Master password, to delete earlier versions of GitHub for good: ",
            ),
        ] {
            let asked = history(action);
            assert_eq!(
                with_language(Language::English, || prompt_for(&asked)).as_deref(),
                Some(expected),
                "(prompt for {action:?})"
            );
            for language in Language::ALL {
                let prompt = with_language(language, || prompt_for(&asked)).unwrap_or_default();
                assert!(
                    prompt.contains("GitHub") && prompt.ends_with(": ") && !prompt.contains('{'),
                    "({tag}): expected a prompt ending in \": \" with the item filled | \
                     received: {prompt:?}",
                    tag = language.tag()
                );
                assert!(
                    language == Language::English || prompt != expected,
                    "({tag}): expected words that differ from English | received: {prompt:?}",
                    tag = language.tag()
                );
            }
        }
    }

    #[test]
    fn the_prompt_for_loosening_the_settings_names_the_database_in_each_language() {
        let loosening = TerminalAsk {
            action: TerminalAction::ChangeSettings,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::Database { path: "~/vault.kdbx".into() },
            )
        };
        let english = with_language(Language::English, || prompt_for(&loosening));
        assert_eq!(
            english.as_deref(),
            Some("Master password, to loosen the key derivation of ~/vault.kdbx: ")
        );
        for language in Language::ALL {
            let prompt = with_language(language, || prompt_for(&loosening)).unwrap_or_default();
            assert!(
                prompt.contains("~/vault.kdbx") && prompt.ends_with(": ") && !prompt.contains('{'),
                "({tag}): expected a prompt ending in \": \" with the path filled | received: \
                 {prompt:?}",
                tag = language.tag()
            );
            assert!(
                language == Language::English || Some(prompt.as_str()) != english.as_deref(),
                "({tag}): expected words that differ from English | received: {prompt:?}",
                tag = language.tag()
            );
        }
    }

    #[test]
    fn the_prompt_for_emptying_the_trash_names_the_database_in_each_language() {
        let emptying = TerminalAsk {
            action: TerminalAction::EmptyTrash,
            ..ask(
                TerminalSecret::MasterPassword,
                TerminalSubject::Database { path: "~/vault.kdbx".into() },
            )
        };
        let english = with_language(Language::English, || prompt_for(&emptying));
        assert_eq!(
            english.as_deref(),
            Some("Master password, to empty the recycle bin of ~/vault.kdbx for good: ")
        );
        for language in Language::ALL {
            let prompt = with_language(language, || prompt_for(&emptying)).unwrap_or_default();
            assert!(
                prompt.contains("~/vault.kdbx") && prompt.ends_with(": ") && !prompt.contains('{'),
                "({tag}): expected a prompt ending in \": \" with the path filled | received: \
                 {prompt:?}",
                tag = language.tag()
            );
            assert!(
                language == Language::English || Some(prompt.as_str()) != english.as_deref(),
                "({tag}): expected words that differ from English | received: {prompt:?}",
                tag = language.tag()
            );
        }
    }

    #[test]
    fn an_unknown_ask_says_so_in_the_language_of_the_user() {
        with_language(Language::BrazilianPortuguese, || {
            let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("typed\n"));
            let answer = prompter.answer(&ask(TerminalSecret::Other, work_key()), &still_waiting);
            assert_eq!(answer, TerminalAnswer::Refused);
            assert!(
                prompter.device.shown.contains("Atualize o chaveiro"),
                "(unknown ask, pt-BR): expected the advice in Portuguese | received: {}",
                prompter.device.shown
            );
        });
    }

    fn new_database_password() -> TerminalAsk {
        TerminalAsk {
            action: TerminalAction::CreateDatabase,
            details: vec!["Key derivation: Argon2id".into()],
            ..ask(
                TerminalSecret::NewPassword,
                TerminalSubject::Database { path: "/home/ana/vault.kdbx".into() },
            )
        }
    }

    #[test]
    fn a_new_password_is_read_twice_and_again_until_both_match() {
        let mut prompter =
            TerminalPrompter::new(ScriptedTerminal::typing("horse\nhose\nhorse\nhorse\n"));

        let answer = prompter.answer(&new_database_password(), &still_waiting);

        assert_eq!(typed_secret(&answer), Some("horse"), "(new password): the answer sent");
        let device = &prompter.device;
        assert_eq!(
            device.shown,
            "Key derivation: Argon2id\nNew master password for /home/ana/vault.kdbx: \nThe same \
             password again: \nThe two passwords differ. Try again.\nNew master password for \
             /home/ana/vault.kdbx: \nThe same password again: \n"
        );
        assert!(
            device.read_while_hidden.iter().all(|hidden| *hidden),
            "(new password): expected every read with echo off"
        );
    }

    #[test]
    fn a_new_password_left_at_the_second_prompt_is_a_refusal() {
        let mut prompter = TerminalPrompter::new(ScriptedTerminal::typing("horse\n"));

        let answer = prompter.answer(&new_database_password(), &still_waiting);

        assert_eq!(answer, TerminalAnswer::Refused, "(input ended at the second prompt)");
    }

    #[test]
    fn a_database_key_change_names_the_database_in_both_prompts_and_languages() {
        let database = || TerminalSubject::Database { path: "C:\\cofre.kdbx".into() };
        let current = TerminalAsk {
            action: TerminalAction::ChangeKey,
            ..ask(TerminalSecret::MasterPassword, database())
        };
        let new = TerminalAsk {
            action: TerminalAction::ChangeKey,
            ..ask(TerminalSecret::NewPassword, database())
        };
        let english = (prompt_for(&current), prompt_for(&new));
        assert_eq!(
            english,
            (
                Some("Current master password of C:\\cofre.kdbx: ".to_owned()),
                Some("New master password for C:\\cofre.kdbx: ".to_owned())
            ),
            "(key change prompts): (current, new)"
        );
        let portuguese = with_language(Language::BrazilianPortuguese, || {
            (prompt_for(&current), prompt_for(&new))
        });
        assert_eq!(
            portuguese,
            (
                Some("Senha mestra atual de C:\\cofre.kdbx: ".to_owned()),
                Some("Nova senha mestra para C:\\cofre.kdbx: ".to_owned())
            ),
            "(key change prompts, pt-BR): (current, new)"
        );
    }

    #[test]
    fn an_import_says_what_each_password_is_for() {
        let database = || TerminalSubject::Database { path: "C:\\cofre.kdbx".into() };
        let export = TerminalAsk {
            action: TerminalAction::OpenImport,
            ..ask(TerminalSecret::Passphrase, database())
        };
        let approval = TerminalAsk {
            action: TerminalAction::Import,
            ..ask(TerminalSecret::MasterPassword, database())
        };

        assert_eq!(
            (prompt_for(&export), prompt_for(&approval)),
            (
                Some("Password of the export C:\\cofre.kdbx: ".to_owned()),
                Some("Master password, to import into C:\\cofre.kdbx: ".to_owned())
            )
        );
    }

    #[test]
    fn an_export_says_what_each_password_is_for() {
        let database = || TerminalSubject::Database { path: "C:\\out.json".into() };
        let export =
            |secret| TerminalAsk { action: TerminalAction::Export, ..ask(secret, database()) };

        assert_eq!(
            (
                prompt_for(&export(TerminalSecret::MasterPassword)),
                prompt_for(&export(TerminalSecret::NewPassword))
            ),
            (
                Some("Master password, to export C:\\out.json: ".to_owned()),
                Some("Password for the export file C:\\out.json: ".to_owned())
            )
        );
    }
}
