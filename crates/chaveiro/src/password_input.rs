// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the password of a login that `chaveiro vault add` or `vault edit` writes.
//!
//! As for an API key, the password never comes from the command line, where other users
//! can read it in the process list and the shell keeps it in its history. At a terminal it
//! is typed twice without echo, so that a typo does not become the stored password; with
//! `--password-stdin` it is the first line of standard input.

use std::io::Read;

use chaveiro_i18n::tr;
use chaveiro_platform::terminal::{Echo, TerminalDevice, read_line};
use chaveiro_proto::SecretText;

use crate::api_key_input::read_secret_line;
use crate::standard_input::unbuffered_standard_input;

/// Reads the password of `item` at `device`, twice, without echo. An empty one is allowed:
/// a new login then has no password, and an edit clears it.
///
/// # Errors
/// A message for end of input (Ctrl+D), a terminal that cannot be read, or two passwords
/// that differ; never what was typed.
pub fn read_new_password(
    device: &mut impl TerminalDevice,
    item: &str,
) -> Result<SecretText, String> {
    let mut ask = |prompt: &str| match read_line(device, prompt, Echo::Hidden) {
        Ok(Some(mut line)) => Ok(SecretText::new(std::mem::take(&mut *line))),
        Ok(None) => Err("(password): expected it typed | received: end of input".to_owned()),
        Err(error) => Err(format!("(password): expected it typed | received: {error}")),
    };
    let first = ask(&tr!("Password for {item}: ", item = item))?;
    let again = ask(tr!("The same password again: "))?;
    if first.expose() != again.expose() {
        return Err(
            "(password): expected the same password twice | received: two different ones; \
             nothing was sent"
                .to_owned(),
        );
    }
    Ok(first)
}

/// Reads `what` at `device` once, without echo, after `prompt`: a TOTP secret or the value
/// of a hidden field, given as an option without its value. Once, unlike a password: the
/// vault keeps no history of these, and a typo shows the next time they are used.
///
/// # Errors
/// A message for end of input or a terminal that cannot be read; never what was typed.
pub fn read_hidden_value(
    device: &mut impl TerminalDevice,
    prompt: &str,
    what: &str,
) -> Result<SecretText, String> {
    match read_line(device, prompt, Echo::Hidden) {
        Ok(Some(mut line)) => Ok(SecretText::new(std::mem::take(&mut *line))),
        Ok(None) => Err(format!("({what}): expected it typed | received: end of input")),
        Err(error) => Err(format!("({what}): expected it typed | received: {error}")),
    }
}

/// Reads the password from the first line of `source`, without its line end.
///
/// # Errors
/// A message for a missing or overlong line, never its content.
pub fn read_password_line(source: &mut impl Read) -> Result<SecretText, String> {
    read_secret_line(source, "password", "the first line")
}

/// `--password-stdin`: the password from the first line of the process's standard input,
/// read without a buffer that would keep it (see [`crate::standard_input`]).
///
/// # Errors
/// Standard input cannot be opened, or as for [`read_password_line`].
pub fn read_password_from_standard_input() -> Result<SecretText, String> {
    read_password_line(&mut unbuffered_standard_input()?)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, Cursor};

    use chaveiro_i18n::{Language, with_language};

    use super::*;

    /// A terminal that types `typed` and records what it showed and whether each read was
    /// hidden.
    #[derive(Default)]
    struct TypingAtTheTerminal {
        typed: VecDeque<u8>,
        shown: String,
        hidden: bool,
        read_while_hidden: Vec<bool>,
    }

    impl TypingAtTheTerminal {
        fn typing(text: &str) -> Self {
            Self { typed: text.bytes().collect(), ..Self::default() }
        }
    }

    impl TerminalDevice for TypingAtTheTerminal {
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

        fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.read_while_hidden.push(self.hidden);
            let Some(byte) = self.typed.pop_front() else { return Ok(0) };
            let Some(slot) = buffer.first_mut() else { return Ok(0) };
            *slot = byte;
            Ok(1)
        }
    }

    #[test]
    fn a_password_typed_twice_the_same_is_taken_and_never_echoed() {
        let mut terminal = TypingAtTheTerminal::typing("correct horse\ncorrect horse\n");
        let password = read_new_password(&mut terminal, "Mail").unwrap();
        assert_eq!(password.expose(), "correct horse");
        assert!(terminal.read_while_hidden.iter().all(|hidden| *hidden), "expected echo off");
        assert_eq!(terminal.shown, "Password for Mail: \nThe same password again: \n");
    }

    #[test]
    fn the_prompts_for_a_new_password_follow_the_language() {
        let mut terminal = TypingAtTheTerminal::typing("correct horse\ncorrect horse\n");
        let password = with_language(Language::BrazilianPortuguese, || {
            read_new_password(&mut terminal, "Mail")
        });
        assert_eq!(password.unwrap().expose(), "correct horse");
        assert_eq!(terminal.shown, "Senha de Mail: \nA mesma senha de novo: \n");
    }

    #[test]
    fn two_different_passwords_or_an_end_of_input_send_nothing() {
        let mut typo = TypingAtTheTerminal::typing("correct horse\ncorrect hrose\n");
        let error = read_new_password(&mut typo, "Mail").unwrap_err();
        assert_eq!(
            error,
            "(password): expected the same password twice | received: two different ones; \
             nothing was sent"
        );
        assert!(!error.contains("horse"));
        let mut ended = TypingAtTheTerminal::typing("correct horse\n");
        assert_eq!(
            read_new_password(&mut ended, "Mail").unwrap_err(),
            "(password): expected it typed | received: end of input"
        );
    }

    #[test]
    fn a_hidden_value_is_typed_once_without_echo() {
        let mut terminal = TypingAtTheTerminal::typing("JBSWY3DPEHPK3PXP\n");
        let value = read_hidden_value(&mut terminal, "TOTP secret for Mail: ", "TOTP").unwrap();
        assert_eq!(value.expose(), "JBSWY3DPEHPK3PXP");
        assert!(terminal.read_while_hidden.iter().all(|hidden| *hidden), "expected echo off");
        assert_eq!(terminal.shown, "TOTP secret for Mail: \n");
        assert_eq!(
            read_hidden_value(&mut TypingAtTheTerminal::typing(""), "pin: ", "field pin")
                .unwrap_err(),
            "(field pin): expected it typed | received: end of input"
        );
    }

    #[test]
    fn standard_input_gives_its_first_line() {
        let mut input = Cursor::new(b"correct horse\r\nnext\n".to_vec());
        assert_eq!(read_password_line(&mut input).unwrap().expose(), "correct horse");
        assert_eq!(
            read_password_line(&mut Cursor::new(Vec::new())).unwrap_err(),
            "(password): expected it on the first line of standard input | received: end of input"
        );
    }
}
