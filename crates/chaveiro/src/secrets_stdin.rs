// SPDX-License-Identifier: GPL-3.0-or-later

//! `--secrets-stdin`: the secrets of a `vault add` or `vault edit`, from standard input.
//!
//! A value on the command line is in the process list from the start and in the shell's
//! history, and a script has no terminal to type in. With `--secrets-stdin` every secret
//! the command asks for comes from standard input, one `name=value` per line. The name is
//! the option that asks for the secret, without its dashes: `password`, `totp`, `number`,
//! `code`, `notes`, `hidden-field <name>`, `identity <field>`. Blank lines are skipped.
//!
//! Each line is read from standard input without the process's buffer (see
//! [`crate::standard_input`]), into a buffer that is wiped. No error repeats a value, nor
//! the name of a line the command did not ask for: without its `name=` such a line could
//! be a secret.

use std::io::{self, Read};

use chaveiro_proto::SecretText;
use zeroize::Zeroizing;

use crate::standard_input::unbuffered_standard_input;

/// The longest line taken: room for notes on one line, far more than any other secret.
const MAX_SECRET_LINE: usize = 16 * 1024;

/// The secrets read, by name, each taken once. Debug shows the names only: a
/// [`SecretText`] prints redacted.
#[derive(Debug)]
pub struct SecretsFromStdin {
    secrets: Vec<(String, SecretText)>,
}

impl SecretsFromStdin {
    /// Reads `source` to its end: one line for each of `expected`, in any order, and no
    /// other.
    ///
    /// # Errors
    /// A line that is not `name=value`, names no secret of `expected` or names one again, a
    /// secret of `expected` with no line, or input that cannot be read. The message names the
    /// line by its number, never by its content.
    pub fn read(source: &mut impl Read, expected: &[String]) -> Result<Self, String> {
        let mut secrets: Vec<(String, SecretText)> = Vec::with_capacity(expected.len());
        let mut number = 0_usize;
        while let Some(line) = next_line(source, number + 1)? {
            number += 1;
            let at = |message: &str| format!("(--secrets-stdin line {number}): {message}");
            if line.is_empty() {
                continue;
            }
            let text = std::str::from_utf8(&line)
                .map_err(|_| at("expected text | received: bytes that are not UTF-8"))?;
            let Some((name, value)) = text.split_once('=') else {
                return Err(at("expected name=value | received: a line without =, not shown"));
            };
            let Some(name) = expected.iter().find(|wanted| wanted.as_str() == name.trim()) else {
                return Err(at(&format!(
                    "expected one of {} | received: another name, not shown",
                    expected.join(", ")
                )));
            };
            if secrets.iter().any(|(taken, _)| taken == name) {
                return Err(at(&format!("expected each name once | received: {name} again")));
            }
            secrets.push((name.clone(), SecretText::new(value.to_owned())));
        }
        if let Some(missing) =
            expected.iter().find(|wanted| !secrets.iter().any(|(name, _)| name == *wanted))
        {
            return Err(format!(
                "(--secrets-stdin): expected a line {missing}=<value> | received: none"
            ));
        }
        Ok(Self { secrets })
    }

    /// [`Self::read`] from the process's standard input.
    ///
    /// # Errors
    /// Standard input cannot be opened, or as for [`Self::read`].
    pub fn read_standard_input(expected: &[String]) -> Result<Self, String> {
        Self::read(&mut unbuffered_standard_input()?, expected)
    }

    /// The secret named `name`, which is then no longer held.
    ///
    /// # Errors
    /// No secret of that name was read, or it was taken already.
    pub fn take(&mut self, name: &str) -> Result<SecretText, String> {
        let index = self.secrets.iter().position(|(held, _)| held == name).ok_or_else(|| {
            format!("(--secrets-stdin): expected a line {name}=<value> | received: none")
        })?;
        Ok(self.secrets.swap_remove(index).1)
    }
}

/// The next line of `source` without its line end, in a buffer that never grows past
/// [`MAX_SECRET_LINE`] and is wiped; `None` at the end of input. `number` names the line in
/// an error.
fn next_line(source: &mut impl Read, number: usize) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    let failed = |received: &str| {
        format!("(--secrets-stdin line {number}): expected a line | received: {received}")
    };
    let mut line = Zeroizing::new(Vec::with_capacity(256));
    let mut ended = false;
    loop {
        let mut byte = [0_u8; 1];
        match source.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => {
                ended = true;
                break;
            }
            Ok(_) if line.len() == MAX_SECRET_LINE => {
                return Err(failed(&format!("a line longer than {MAX_SECRET_LINE} bytes")));
            }
            Ok(_) => {
                // Grown by hand so that no copy of a part of the secret is left behind.
                if line.len() == line.capacity() {
                    let mut larger = Zeroizing::new(Vec::with_capacity(line.capacity() * 2));
                    larger.extend_from_slice(&line);
                    line = larger;
                }
                line.push(byte[0]);
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(failed(&error.to_string())),
        }
    }
    if line.is_empty() && !ended {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    fn read(input: &str, expected: &[&str]) -> Result<SecretsFromStdin, String> {
        SecretsFromStdin::read(&mut Cursor::new(input.as_bytes().to_vec()), &names(expected))
    }

    #[test]
    fn each_secret_is_read_by_its_name_in_any_order() {
        let mut secrets = read(
            "totp=JBSWY3DPEHPK3PXP\r\n\nhidden-field pin=12=34\npassword=correct horse",
            &["password", "totp", "hidden-field pin"],
        )
        .unwrap();
        assert_eq!(secrets.take("password").unwrap().expose(), "correct horse");
        assert_eq!(secrets.take("totp").unwrap().expose(), "JBSWY3DPEHPK3PXP");
        // Only the first = ends the name.
        assert_eq!(secrets.take("hidden-field pin").unwrap().expose(), "12=34");
        assert_eq!(
            secrets.take("totp").unwrap_err(),
            "(--secrets-stdin): expected a line totp=<value> | received: none"
        );
    }

    #[test]
    fn a_bad_line_is_named_by_its_number_and_never_shown() {
        let cases = [
            (
                "password=a\nhunter2\n",
                "(--secrets-stdin line 2): expected name=value | received: a line without =, not shown",
            ),
            (
                "hunter2=x\n",
                "(--secrets-stdin line 1): expected one of password | received: another name, not shown",
            ),
            (
                "password=hunter2\npassword=hunter3\n",
                "(--secrets-stdin line 2): expected each name once | received: password again",
            ),
            ("", "(--secrets-stdin): expected a line password=<value> | received: none"),
        ];
        for (input, expected) in cases {
            let error = read(input, &["password"]).unwrap_err();
            assert_eq!(error, expected, "(input {input:?})");
            assert!(!error.contains("hunter"), "(input {input:?}): the error shows a value");
        }
        let long = format!("password={}\n", "x".repeat(MAX_SECRET_LINE));
        let error = read(&long, &["password"]).unwrap_err();
        assert_eq!(
            error,
            format!(
                "(--secrets-stdin line 1): expected a line | received: a line longer than {MAX_SECRET_LINE} bytes"
            )
        );
        let not_text = SecretsFromStdin::read(
            &mut Cursor::new(b"password=\xff\n".to_vec()),
            &names(&["password"]),
        )
        .unwrap_err();
        assert_eq!(
            not_text,
            "(--secrets-stdin line 1): expected text | received: bytes that are not UTF-8"
        );
    }

    #[test]
    fn an_empty_value_is_a_value() {
        let mut secrets = read("password=\n", &["password"]).unwrap();
        assert_eq!(secrets.take("password").unwrap().expose(), "");
    }
}
