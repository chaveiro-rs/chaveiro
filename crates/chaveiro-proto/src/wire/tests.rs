// SPDX-License-Identifier: GPL-3.0-or-later

use std::io::Cursor;

use super::*;
use crate::SecretText;
use crate::items::VaultFieldValue;
use crate::status::{capabilities, capability};
use crate::test_support::{assert_all_zero, refusal};

#[test]
fn request_of_another_version_is_refused_naming_both_versions() {
    let error = refusal(r#"{"version":2,"request":"status"}"#);
    assert_eq!(error.code, ErrorCode::UnsupportedVersion);
    assert!(error.message.contains("expected version 1 | received: 2"), "{error}");
    // A newer request the daemon does not know is still a version problem first.
    assert_eq!(
        refusal(r#"{"version":7,"request":"teleport"}"#).code,
        ErrorCode::UnsupportedVersion
    );
    let missing = refusal(r#"{"request":"status"}"#);
    assert!(missing.message.contains("received: none"), "{missing}");
}

#[test]
fn unknown_request_is_refused_naming_the_known_ones() {
    let error = refusal(r#"{"version":1,"request":"teleport"}"#);
    assert_eq!(error.code, ErrorCode::UnknownRequest);
    assert!(error.message.contains("ssh-lock"), "{error}");
    assert!(error.message.contains("received: \"teleport\""), "{error}");
}

#[test]
fn malformed_requests_are_refused_and_the_connection_stays_usable() {
    let lines = "not json\n[1]\n{\"version\":1}\n{\"version\":1,\"request\":\"audit-tail\"}\n{\"version\":1,\"request\":\"status\"}\n";
    let mut source = Cursor::new(lines);
    for _ in 0..4 {
        let error = read_request(&mut source).unwrap().unwrap().unwrap_err();
        assert_eq!(error.code, ErrorCode::Malformed, "{error}");
        assert!(error.message.starts_with("(control request): expected"), "{error}");
    }
    assert_eq!(
        read_request(&mut source).unwrap(),
        Some(Ok(IncomingRequest {
            request: Request::Status,
            terminal: false,
            terminal_confirm: false,
            vault: None
        }))
    );
}

#[test]
fn oversized_and_truncated_lines_are_stream_errors() {
    let oversized = format!("{}\n", "x".repeat(MAX_REQUEST_LENGTH + 1));
    let error = read_request(&mut Cursor::new(oversized)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("at most 65536 bytes"), "{error}");

    let truncated = r#"{"version":1,"req"#;
    let error = read_request(&mut Cursor::new(truncated)).unwrap_err();
    assert!(error.to_string().contains("end of stream after 17 bytes"), "{error}");
}

#[test]
fn line_of_exactly_the_limit_is_read() {
    let line = format!("{}\n", "x".repeat(16));
    let read = read_line(&mut Cursor::new(line), 16, "test").unwrap().unwrap();
    assert_eq!(read.len(), 16);
}

#[test]
fn a_line_of_the_limit_before_its_newline_is_read_and_one_byte_more_is_refused() {
    for limit in [MAX_REQUEST_LENGTH, MAX_RESPONSE_LENGTH] {
        for (content, accepted) in [(limit, true), (limit + 1, false)] {
            let text = format!("{}\n", "x".repeat(content));
            // In one piece and in pieces: the limit is the line's, not a read's.
            for chunk in [text.len(), 8 * 1024] {
                let mut source = io::BufReader::with_capacity(chunk, text.as_bytes());
                match read_line(&mut source, limit, "test") {
                    Ok(Some(line)) if accepted => assert_eq!(line.len(), limit),
                    Err(error) if !accepted => assert!(
                        error
                            .to_string()
                            .contains(&format!("expected a line of at most {limit} bytes")),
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
}

#[test]
fn wiped_line_writer_writes_what_serde_json_writes() {
    // Long enough to grow the writer past its first buffer.
    let field = VaultFieldValue {
        item: "Mail".into(),
        item_id: "0f3c".into(),
        field: "notes".into(),
        value: SecretText::new("long secret ".repeat(400)),
        seconds_remaining: None,
    };
    let response = Response::VaultField(field);
    let mut written = Vec::new();
    write_response(&mut written, &response).unwrap();
    let mut expected = serde_json::to_vec(&response).unwrap();
    expected.push(b'\n');
    assert!(written == expected, "(written line): expected the serde_json bytes and a newline");
}

#[test]
fn wiping_reader_wipes_a_consumed_line_and_keeps_the_next() {
    let lines = b"{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n{\"answer\":\"refused\"}\n";
    let mut reader = WipingBufReader::new(Cursor::new(lines.to_vec()));
    let Some(TerminalAnswer::Secret { secret }) = read_terminal_answer(&mut reader).unwrap() else {
        panic!("(first answer): expected a secret");
    };
    assert_eq!(secret.expose(), "hunter2");
    let first = lines.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    assert_all_zero(&reader.whole_buffer()[..first], "consumed answer in the read buffer");
    assert_eq!(reader.buffer(), &lines[first..], "(unread bytes): expected the second line");
    assert_eq!(read_terminal_answer(&mut reader).unwrap(), Some(TerminalAnswer::Refused));
    assert_all_zero(reader.whole_buffer(), "read buffer after both answers");
}

#[test]
fn wiping_reader_reads_a_line_longer_than_its_buffer() {
    let long = "y".repeat(READ_BUFFER_CAPACITY * 3);
    let mut source = format!("{long}\n").into_bytes();
    source.extend_from_slice(b"next\n");
    let mut reader = WipingBufReader::new(Cursor::new(source));
    let line = read_line(&mut reader, MAX_RESPONSE_LENGTH, "long line").unwrap().unwrap();
    assert!(line.as_slice() == long.as_bytes(), "(long line): expected {} y bytes", long.len());
    let next = read_line(&mut reader, MAX_RESPONSE_LENGTH, "next line").unwrap().unwrap();
    assert_eq!(next.as_slice(), b"next");
    assert_eq!(read_line(&mut reader, MAX_RESPONSE_LENGTH, "end").unwrap(), None);
}

/// #208: a request names its vault beside the version; one that names none is for the
/// default vault.
#[test]
fn a_request_names_its_vault_beside_the_version() {
    let named = "{\"version\":1,\"vault\":\"work\",\"request\":\"vault-unlock\"}\n";
    assert_eq!(
        read_request(&mut Cursor::new(named)).unwrap(),
        Some(Ok(IncomingRequest {
            request: Request::VaultUnlock,
            terminal: false,
            terminal_confirm: false,
            vault: Some("work".to_owned()),
        }))
    );
    let error = refusal(r#"{"version":1,"vault":7,"request":"vault-unlock"}"#);
    assert_eq!(error.code, ErrorCode::Malformed, "(vault 7): expected a refusal | {error}");
    assert!(
        capabilities().iter().any(|name| name == capability::VAULT_NAMES),
        "(capabilities): expected {} listed",
        capability::VAULT_NAMES
    );
}

#[test]
fn answers_are_read_and_a_malformed_one_does_not_echo_the_secret() {
    let lines = "{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n{\"answer\":\"refused\"}\n";
    let mut source = Cursor::new(lines);
    let Some(TerminalAnswer::Secret { secret }) = read_terminal_answer(&mut source).unwrap() else {
        panic!("expected a secret");
    };
    assert_eq!(secret.expose(), "hunter2");
    assert_eq!(read_terminal_answer(&mut source).unwrap(), Some(TerminalAnswer::Refused));
    assert_eq!(read_terminal_answer(&mut source).unwrap(), None);

    let wrong = "{\"answer\":\"secret\",\"secret\":\"hunter2\",\"extra\":[}\n";
    let error = read_terminal_answer(&mut Cursor::new(wrong)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!error.to_string().contains("hunter2"), "received: {error}");
}
