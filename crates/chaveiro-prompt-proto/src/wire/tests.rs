// SPDX-License-Identifier: MIT OR Apache-2.0

use std::io::Cursor;

use super::*;
use crate::request::PromptRequest;
use crate::response::{Decision, PromptResponse, QuickUnlockAnswer, Verdict};
use crate::test_support::login_request;

#[test]
fn messages_round_trip_through_the_line_framing() {
    let response = PromptResponse {
        id: "42".into(),
        decision: Decision::Approve,
        secret: Some(Secret::new("correct horse\n\"battery\"".into())),
        retention: Some("8h".into()),
        burst: true,
        quick_unlock: None,
        sign_session: false,
    };
    let mut stream = Vec::new();
    write_message(&mut stream, &login_request()).unwrap();
    write_message(&mut stream, &response).unwrap();
    write_message(
        &mut stream,
        &Verdict::Rejected { message: "Wrong passphrase".into(), reason: None },
    )
    .unwrap();
    // A newline inside a secret is escaped, so each message is still exactly one line.
    assert_eq!(stream.iter().filter(|byte| **byte == b'\n').count(), 3);

    let mut source = Cursor::new(stream);
    assert_eq!(read_message::<PromptRequest>(&mut source).unwrap(), Some(login_request()));
    assert_eq!(read_message::<PromptResponse>(&mut source).unwrap(), Some(response));
    assert_eq!(
        read_message::<Verdict>(&mut source).unwrap(),
        Some(Verdict::Rejected { message: "Wrong passphrase".into(), reason: None })
    );
    assert_eq!(read_message::<Verdict>(&mut source).unwrap(), None);
}

#[test]
fn a_line_cut_by_end_of_stream_is_an_error_not_a_message() {
    let error = read_message::<Verdict>(&mut Cursor::new(b"{\"verdict\":\"accepted\"}".to_vec()))
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "(prompt message): expected a line ending in \\n | received: end of stream after 22 bytes"
    );
}

#[test]
fn an_oversized_line_is_refused_before_it_is_buffered_whole() {
    let mut source = Cursor::new(vec![b'x'; MAX_LINE_LENGTH + 10]);
    let error = read_message::<Verdict>(&mut source).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("at most 65536 bytes"), "received: {error}");
}

#[test]
fn a_line_of_the_limit_newline_included_is_read_and_one_byte_more_is_refused() {
    for (content, accepted) in [(MAX_LINE_LENGTH - 1, true), (MAX_LINE_LENGTH, false)] {
        let text = format!("{}\n", "x".repeat(content));
        // In one piece and a byte at a time: the limit is the line's, not a read's.
        for chunk in [text.len(), 1] {
            let mut source = io::BufReader::with_capacity(chunk, text.as_bytes());
            match read_line(&mut source) {
                Ok(Some(line)) if accepted => assert_eq!(line.len(), MAX_LINE_LENGTH),
                Err(error) if !accepted => assert!(
                    error.to_string().contains("expected a line of at most 65536 bytes"),
                    "received: {error}"
                ),
                other => panic!(
                    "({content} bytes, {chunk} a read): expected accepted = {accepted} | \
                     received: {:?}",
                    other.map(|line| line.map(|line| line.len()))
                ),
            }
        }
    }
}

#[test]
fn a_malformed_message_error_does_not_echo_the_secret() {
    let line = b"{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"hunter2\",\"retention\":5}\n";
    let error = read_message::<PromptResponse>(&mut Cursor::new(line.to_vec())).unwrap_err();
    assert!(!error.to_string().contains("hunter2"), "received: {error}");
}

/// A stream that hands out one byte per `fill_buf`, as a pipe may when the other side
/// writes slowly.
struct OneByteAtATime {
    bytes: Vec<u8>,
    position: usize,
}

impl io::Read for OneByteAtATime {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = available.len().min(out.len());
        out[..count].copy_from_slice(&available[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl BufRead for OneByteAtATime {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        Ok(self.bytes.get(self.position..).unwrap_or_default().get(..1).unwrap_or_default())
    }

    fn consume(&mut self, amount: usize) {
        self.position += amount;
    }
}

#[test]
fn a_line_read_in_pieces_never_moves_to_a_larger_buffer() {
    let text = format!("{{\"secret\":\"{}\"}}\n", "hunter2 ".repeat(500));
    let mut source = OneByteAtATime { bytes: text.clone().into_bytes(), position: 0 };
    let line = read_line(&mut source).unwrap().unwrap();
    assert!(line.as_slice() == text.as_bytes(), "(line): expected the bytes sent");
    assert_eq!(
        line.capacity(),
        MAX_LINE_LENGTH,
        "(line buffer): expected the capacity it started with, so no earlier buffer was \
         left unwiped | received: {}",
        line.capacity()
    );
}

#[test]
fn a_long_answer_is_serialized_without_moving_to_a_larger_buffer() {
    let response = PromptResponse {
        id: "1".into(),
        decision: Decision::Approve,
        secret: Some(Secret::new("correct horse ".repeat(1000))),
        retention: None,
        burst: false,
        quick_unlock: None,
        sign_session: false,
    };
    let line = serialize_line(&response).unwrap();
    let mut expected = serde_json::to_vec(&response).unwrap();
    expected.push(b'\n');
    assert!(*line == expected, "(serialized line): expected the serde_json bytes and \\n");
    assert_eq!(
        line.capacity(),
        MAX_LINE_LENGTH,
        "(serialized line buffer): expected the capacity it started with, so no earlier \
         buffer was left unwiped | received: {}",
        line.capacity()
    );
}

#[test]
fn a_secret_with_escapes_reads_back_as_it_was_written() {
    let secrets = ["plain", "quote \" and backslash \\", "new\nline\ttab\r\u{1}\u{1f}", "é ü 😀 /"];
    for secret in secrets {
        let response = PromptResponse {
            id: "1".into(),
            decision: Decision::Approve,
            secret: Some(Secret::new(secret.to_owned())),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        let mut stream = Vec::new();
        write_message(&mut stream, &response).unwrap();
        let read = read_message::<PromptResponse>(&mut Cursor::new(stream)).unwrap();
        assert_eq!(read, Some(response), "(secret {secret:?}): expected it back unchanged");
    }
}

#[test]
fn every_json_escape_in_a_secret_is_decoded() {
    // Escapes serde_json does not write but another prompter may.
    let line =
        "{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"\\/\\b\\f\\u00e9é\\ud83d\\ude00A\"}\n";
    let read = read_message::<PromptResponse>(&mut Cursor::new(line)).unwrap().unwrap();
    assert_eq!(read.secret.as_ref().map(Secret::expose), Some("/\u{8}\u{c}éé😀A"));
}

#[test]
fn a_broken_escape_in_a_secret_is_an_error() {
    let line = "{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"\\ud83d\"}\n";
    let error = read_message::<PromptResponse>(&mut Cursor::new(line)).unwrap_err();
    assert!(
        error.to_string().contains("(JSON string): expected a low surrogate"),
        "(lone high surrogate): expected the decoder's error | received: {error}"
    );
}

#[test]
fn a_quick_unlock_signature_with_escapes_reads_back_as_it_was_written() {
    // The answer is an internally tagged enum: serde buffers it before the variant is
    // known, which a borrowed raw value cannot pass through.
    let response = PromptResponse {
        id: "1".into(),
        decision: Decision::Approve,
        secret: None,
        retention: None,
        burst: false,
        quick_unlock: Some(QuickUnlockAnswer::Signed {
            signature: Secret::new("sig \"with\" \\ escapes\n".into()),
        }),
        sign_session: false,
    };
    let mut stream = Vec::new();
    write_message(&mut stream, &response).unwrap();
    let read = read_message::<PromptResponse>(&mut Cursor::new(stream)).unwrap();
    assert_eq!(read, Some(response), "(quick unlock signature): expected it back unchanged");
}

#[test]
fn a_null_secret_reads_as_none() {
    let line = b"{\"id\":\"1\",\"decision\":\"deny\",\"secret\":null}\n";
    let read = read_message::<PromptResponse>(&mut Cursor::new(line.to_vec())).unwrap();
    assert_eq!(read.and_then(|response| response.secret), None);
}

#[test]
fn secret_debug_is_redacted() {
    let secret = Secret::new("hunter2".into());
    assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
    assert_eq!(secret.expose(), "hunter2");
}
