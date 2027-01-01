// SPDX-License-Identifier: GPL-3.0-or-later

//! A secret with every character JSON escapes crosses the control channel, both ways, and
//! no memory block freed on the way still holds its text.
//!
//! The global allocator of this test binary looks into every block before it frees it, so
//! this is its own test target.

use std::io::{self, Cursor, Read, Write};

use chaveiro_proto::{
    Client, Request, Response, SecretText, TerminalAnswer, VaultCustomField, VaultFieldKind,
    VaultLogin, read_request, read_terminal_answer, write_response,
};
use chaveiro_test_alloc::{
    Needle, SecretScanningAllocator, assert_no_unwiped_copy, watch, watch_for,
};
use zeroize::Zeroizing;

/// A quote, a backslash, a slash, a newline, a tab and a control character: each is
/// escaped on the wire, so the decoded text appears nowhere in a line.
const SECRET: &str = "s3cr3t \"quoted\" back\\slash/ new\nline\ttab \u{1}ctl";

#[global_allocator]
static ALLOCATOR: SecretScanningAllocator = SecretScanningAllocator;

/// A daemon that has already written its answer: the client reads `answer` and the request
/// it writes is kept in `written`. Both buffers are wiped when dropped and big enough from
/// the start, so the stream itself leaves no copy.
struct AnsweredDaemonStream {
    answer: Cursor<Zeroizing<Vec<u8>>>,
    written: Zeroizing<Vec<u8>>,
}

impl Read for AnsweredDaemonStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.answer.read(out)
    }
}

impl Write for AnsweredDaemonStream {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn secret() -> SecretText {
    SecretText::new(SECRET.to_owned())
}

/// A line buffer that holds every line of this test without growing.
fn line_buffer() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(Vec::with_capacity(64 * 1024))
}

#[test]
fn a_secret_with_escapes_leaves_no_unwiped_copy_on_either_side() {
    watch_for(vec![Needle::new("the secret", SECRET)]);
    watch(|| {
        // Daemon: answers each of two requests with a generated password.
        let mut answer = line_buffer();
        for _ in 0..2 {
            write_response(&mut *answer, &Response::GeneratedPassword { password: secret() })
                .unwrap();
        }

        // Client: sends two secrets at the top of a request and reads the answer, then a
        // login whose secrets sit in nested objects and an array.
        let stream = AnsweredDaemonStream { answer: Cursor::new(answer), written: line_buffer() };
        let mut client = Client::new(stream);
        let request = Request::VaultLoginApiKey {
            client_id: secret(),
            client_secret: secret(),
            accept_kdf_change: false,
        };
        let Response::GeneratedPassword { password } = client.call(&request).unwrap() else {
            panic!("(client): expected a generated password")
        };
        assert!(password.expose() == SECRET, "(generated password): expected it unchanged");
        let login = VaultLogin {
            name: "login".into(),
            password: Some(secret()),
            notes: Some(secret()),
            fields: vec![VaultCustomField::of_kind("pin".into(), secret(), VaultFieldKind::Hidden)],
            ..VaultLogin::default()
        };
        client.call(&Request::VaultCreateLogin { login: login.clone() }).unwrap();

        // Daemon: reads both.
        let stream = client.into_inner();
        let mut written = &stream.written[..];
        let first = read_request(&mut written).unwrap().unwrap().unwrap();
        assert!(first.request == request, "(API key request): expected it unchanged");
        let second = read_request(&mut written).unwrap().unwrap().unwrap();
        assert!(
            second.request == Request::VaultCreateLogin { login },
            "(login request): expected it unchanged"
        );

        // Client: answers a terminal ask; daemon: reads the answer.
        let mut typed = line_buffer();
        serde_json::to_writer(&mut *typed, &TerminalAnswer::Secret { secret: secret() }).unwrap();
        typed.push(b'\n');
        let read = read_terminal_answer(&mut &typed[..]).unwrap();
        assert!(
            read == Some(TerminalAnswer::Secret { secret: secret() }),
            "(terminal answer): expected it unchanged"
        );
    });
    assert_no_unwiped_copy("the secret");
}
