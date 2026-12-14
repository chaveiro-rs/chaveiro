// SPDX-License-Identifier: GPL-3.0-or-later

//! Standard input, read without the buffer of `std::io::stdin()`.
//!
//! `std::io::stdin()` reads through one buffer of 8 KiB for the whole process, which is
//! never wiped: a secret read through it, and whatever input followed it, would stay in
//! memory until the process ends. The secrets of `--secrets-stdin`, `--password-stdin` and
//! an API key piped to `vault login --api-key` are read instead from a second handle to the
//! same input, a byte at a time, into buffers that are wiped. Nothing is read past the last
//! line taken, and nothing in `chaveiro` reads standard input through `std::io::stdin()`, so
//! that buffer is never filled.

use std::fs::File;
use std::io;

/// A second handle to standard input, read without a buffer. Dropping it closes that
/// handle only.
///
/// # Errors
/// The process has no standard input, or the system would not copy its handle.
pub fn unbuffered_standard_input() -> Result<File, String> {
    #[cfg(unix)]
    let handle = {
        use std::os::fd::AsFd;
        io::stdin().as_fd().try_clone_to_owned().map(File::from)
    };
    #[cfg(windows)]
    let handle = {
        use std::os::windows::io::AsHandle;
        io::stdin().as_handle().try_clone_to_owned().map(File::from)
    };
    handle.map_err(|error| {
        format!("(standard input): expected a handle to read the secrets from | received: {error}")
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    use super::*;
    use crate::api_key_input::read_api_key_from_standard_input;
    use crate::password_input::read_password_from_standard_input;
    use crate::secrets_stdin::SecretsFromStdin;

    /// Set in a child of the test binary to the reader it runs on its standard input.
    const READER_VARIABLE: &str = "CHAVEIRO_TEST_STANDARD_INPUT_READER";

    /// The line after the ones a reader takes.
    const LEFT_OVER: &str = "left for the next reader\n";

    /// What the reader child runs: the reader named by [`READER_VARIABLE`], then the rest of
    /// standard input from a new handle. A reader that read ahead through a buffer would
    /// leave nothing there. In the parent it does nothing.
    #[test]
    fn standard_input_reader_child() {
        let Some(reader) = std::env::var_os(READER_VARIABLE) else { return };
        let expected_rest = match reader.to_str() {
            Some("password") => {
                let password = read_password_from_standard_input().unwrap();
                assert_eq!(password.expose(), "correct horse", "(password line)");
                LEFT_OVER
            }
            Some("api-key") => {
                let key = read_api_key_from_standard_input().unwrap();
                assert_eq!(
                    (key.client_id.expose(), key.client_secret.expose()),
                    ("user.1234", "secretPart"),
                    "(API key lines)"
                );
                LEFT_OVER
            }
            Some("secrets") => {
                let names = ["password".to_owned(), "hidden-field pin".to_owned()];
                let mut secrets = SecretsFromStdin::read_standard_input(&names).unwrap();
                assert_eq!(secrets.take("hidden-field pin").unwrap().expose(), "1234");
                assert_eq!(secrets.take("password").unwrap().expose(), "correct horse");
                // They take every line, to the end of input.
                ""
            }
            other => panic!("({READER_VARIABLE}): expected a reader's name | received: {other:?}"),
        };
        let mut rest = Vec::new();
        unbuffered_standard_input().unwrap().read_to_end(&mut rest).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&rest),
            expected_rest,
            "(standard input after the {reader:?} reader): expected the lines it did not take"
        );
    }

    /// Runs the reader child for `reader` with `input` on its standard input.
    fn run_reader_child(reader: &str, input: &str) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "standard_input::tests::standard_input_reader_child", "--nocapture"])
            .env(READER_VARIABLE, reader)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Dropped after the write, so that the child sees the end of its input.
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "(reader {reader}): expected the child to pass | received: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn the_password_line_leaves_the_rest_of_standard_input_unread() {
        run_reader_child("password", &format!("correct horse\n{LEFT_OVER}"));
    }

    #[test]
    fn the_api_key_lines_leave_the_rest_of_standard_input_unread() {
        run_reader_child("api-key", &format!("user.1234\r\nsecretPart\n{LEFT_OVER}"));
    }

    #[test]
    fn the_secrets_are_read_from_standard_input() {
        run_reader_child("secrets", "hidden-field pin=1234\npassword=correct horse\n");
    }
}
