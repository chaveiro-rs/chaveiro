// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading a personal API key for `chaveiro vault login --api-key`.
//!
//! The key never comes from the command line, where other users can read it in the
//! process list and the shell keeps it in its history. At a terminal it is typed, or
//! pasted, without echo; otherwise standard input gives it as two lines, `client_id`
//! then `client_secret`, as a provisioning script pipes them from a file only its user
//! can read. The agent checks the shape; this module only reads.

use std::io::{self, Read};

use chaveiro_i18n::tr;
use chaveiro_platform::terminal::{Echo, TerminalDevice, read_line};
use chaveiro_proto::SecretText;
use zeroize::Zeroizing;

use crate::standard_input::unbuffered_standard_input;

/// The longest line accepted on standard input: far more than a key takes.
const MAX_LINE_LENGTH: usize = 4096;

/// The two halves of a key as typed, each wiped when dropped.
#[derive(Debug)]
pub struct ApiKeyInput {
    /// `user.<uuid>`, presumably.
    pub client_id: SecretText,
    /// The key's secret.
    pub client_secret: SecretText,
}

/// Reads the key at `device`, both halves hidden.
///
/// # Errors
/// A message naming the half that was not given: end of input (Ctrl+D), or a terminal
/// that cannot be read.
pub fn read_api_key_from_terminal(device: &mut impl TerminalDevice) -> Result<ApiKeyInput, String> {
    let mut ask = |prompt: &str, field: &str| match read_line(device, prompt, Echo::Hidden) {
        Ok(Some(mut line)) => Ok(SecretText::new(std::mem::take(&mut *line))),
        Ok(None) => Err(format!("({field}): expected it typed | received: end of input")),
        Err(error) => Err(format!("({field}): expected it typed | received: {error}")),
    };
    let client_id = ask(tr!("API key client_id: "), "client_id")?;
    let client_secret = ask(tr!("API key client_secret: "), "client_secret")?;
    Ok(ApiKeyInput { client_id, client_secret })
}

/// Reads the key from `source`: `client_id` on the first line, `client_secret` on the
/// second. A `\r` before the newline is dropped; anything after the second line is left
/// unread.
///
/// # Errors
/// A message naming the missing or overlong line, never its content.
pub fn read_api_key_lines(source: &mut impl Read) -> Result<ApiKeyInput, String> {
    let client_id = read_secret_line(source, "client_id", "the first line")?;
    let client_secret = read_secret_line(source, "client_secret", "the second line")?;
    Ok(ApiKeyInput { client_id, client_secret })
}

/// The key from the first two lines of the process's standard input, read without a
/// buffer that would keep it (see [`crate::standard_input`]).
///
/// # Errors
/// Standard input cannot be opened, or as for [`read_api_key_lines`].
pub fn read_api_key_from_standard_input() -> Result<ApiKeyInput, String> {
    read_api_key_lines(&mut unbuffered_standard_input()?)
}

/// One line of `source`, read a byte at a time into a buffer that never grows past
/// [`MAX_LINE_LENGTH`] and is wiped: a buffer that grew would leave copies behind. Errors
/// name `field` and `which` line it was expected on.
pub(crate) fn read_secret_line(
    source: &mut impl Read,
    field: &str,
    which: &str,
) -> Result<SecretText, String> {
    let failed = |received: String| {
        format!("({field}): expected it on {which} of standard input | received: {received}")
    };
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_LINE_LENGTH));
    let mut ended = false;
    loop {
        let mut byte = [0_u8; 1];
        match source.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => {
                ended = true;
                break;
            }
            Ok(_) if line.len() == MAX_LINE_LENGTH => {
                return Err(failed(format!("a line longer than {MAX_LINE_LENGTH} bytes")));
            }
            Ok(_) => line.push(byte[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failed(error.to_string())),
        }
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() && !ended {
        return Err(failed("end of input".to_owned()));
    }
    let text = std::str::from_utf8(&line).map_err(|_| failed("bytes that are not UTF-8".into()))?;
    Ok(SecretText::new(text.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::Cursor;

    use chaveiro_i18n::{Language, with_language};

    use super::*;

    #[test]
    fn two_lines_give_the_two_halves_without_their_line_ends() {
        let mut input = Cursor::new(b"user.1234\r\nsecretPart\nleft unread\n".to_vec());
        let key = read_api_key_lines(&mut input).unwrap();
        assert_eq!(
            (key.client_id.expose(), key.client_secret.expose()),
            ("user.1234", "secretPart")
        );
        // A last line without a newline counts.
        let key = read_api_key_lines(&mut Cursor::new(b"user.1\nsecret".to_vec())).unwrap();
        assert_eq!(key.client_secret.expose(), "secret");
    }

    #[test]
    fn a_missing_or_overlong_line_is_named_without_its_content() {
        let missing = read_api_key_lines(&mut Cursor::new(b"user.1\n".to_vec())).unwrap_err();
        assert_eq!(
            missing,
            "(client_secret): expected it on the second line of standard input | received: end \
             of input"
        );
        let nothing = read_api_key_lines(&mut Cursor::new(Vec::new())).unwrap_err();
        assert!(nothing.starts_with("(client_id): expected it on the first line"), "{nothing}");
        let long = format!("{}\nsecret\n", "x".repeat(MAX_LINE_LENGTH + 1));
        let error = read_api_key_lines(&mut Cursor::new(long.into_bytes())).unwrap_err();
        assert_eq!(
            error,
            "(client_id): expected it on the first line of standard input | received: a line \
             longer than 4096 bytes"
        );
        assert!(!error.contains("xxx"));
    }

    /// A terminal that types `typed` and records whether each read was hidden.
    #[derive(Default)]
    struct ScriptedTerminal {
        typed: VecDeque<u8>,
        shown: String,
        hidden: bool,
        read_while_hidden: Vec<bool>,
    }

    impl TerminalDevice for ScriptedTerminal {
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
    fn at_a_terminal_both_halves_are_read_hidden() {
        let mut terminal = ScriptedTerminal {
            typed: b"user.1\nsecret\n".iter().copied().collect(),
            ..Default::default()
        };
        let key = read_api_key_from_terminal(&mut terminal).unwrap();
        assert_eq!((key.client_id.expose(), key.client_secret.expose()), ("user.1", "secret"));
        assert!(terminal.read_while_hidden.iter().all(|hidden| *hidden), "expected echo off");
        // Only the prompts show: nothing typed is echoed.
        assert_eq!(terminal.shown, "API key client_id: \nAPI key client_secret: \n");

        let mut ended =
            ScriptedTerminal { typed: b"user.1\n".iter().copied().collect(), ..Default::default() };
        assert_eq!(
            read_api_key_from_terminal(&mut ended).unwrap_err(),
            "(client_secret): expected it typed | received: end of input"
        );
    }

    #[test]
    fn the_prompts_for_the_api_key_follow_the_language() {
        let mut terminal = ScriptedTerminal {
            typed: b"user.1\nsecret\n".iter().copied().collect(),
            ..Default::default()
        };
        with_language(Language::BrazilianPortuguese, || read_api_key_from_terminal(&mut terminal))
            .unwrap();
        assert_eq!(
            terminal.shown,
            "client_id da chave de API: \nclient_secret da chave de API: \n"
        );
    }
}
