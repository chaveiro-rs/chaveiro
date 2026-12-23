// SPDX-License-Identifier: GPL-3.0-or-later

//! A real Git over HTTP, with `chaveiro git-credential` as its credential helper: a server on
//! 127.0.0.1 that wants Basic authentication, a throwaway Git configuration with the two
//! helper lines of docs/command-line.md, and a KeePass database with the login.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Sender};
use std::thread;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chaveiro_kdbx::CompositeKey;
use chaveiro_kdbx::test_support::{Kdbx4Writer, TestEntry, TestField, TestGroup, database_xml};

use crate::AGENT_CHILD_TEST;
use crate::run::SecretSearchRun;

const MASTER_PASSWORD_VALUE: &str = "git-helper-master-Vn3pQ8";
const TOKEN_VALUE: &str = "git-helper-token-Lk7wZ2";

/// What a server that keeps one repository behind Basic authentication answers. Git reads it
/// as the dumb HTTP protocol, which is two files.
fn answer(mut stream: TcpStream, authorizations: &Sender<Option<String>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request = String::new();
    reader.read_line(&mut request).unwrap();
    let mut authorization = None;
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).unwrap() == 0 || header == "\r\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("authorization")
        {
            authorization = Some(value.trim().to_owned());
        }
    }
    let (status, body) = if authorization.is_none() {
        ("401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"", "")
    } else if request.contains("/info/refs") {
        ("200 OK", "1111111111111111111111111111111111111111\trefs/heads/main\n")
    } else {
        ("200 OK", "ref: refs/heads/main\n")
    };
    authorizations.send(authorization).unwrap();
    let length = body.len();
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {length}\r\n\
         Connection: close\r\n\r\n{body}"
    );
}

/// A database with one login, for `url`.
fn database(url: &str) -> Vec<u8> {
    let mut forge = TestEntry::login(2, "Forge", "ana", TOKEN_VALUE);
    forge.fields.push(TestField { key: "URL".into(), value: url.into(), protected: false });
    let root =
        TestGroup { uuid: [1; 16], name: "Root".into(), entries: vec![forge], groups: Vec::new() };
    let writer = Kdbx4Writer::new();
    let xml = database_xml("Git helper", None, &root, &mut writer.protector());
    writer.write(&CompositeKey::new(Some(MASTER_PASSWORD_VALUE), None).unwrap(), &xml)
}

#[test]
fn git_logs_in_over_http_with_the_login_of_the_vault_and_saves_it_nowhere() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (sender, authorizations) = mpsc::channel();
    thread::spawn(move || {
        for stream in listener.incoming() {
            answer(stream.unwrap(), &sender);
        }
    });

    let mut run = SecretSearchRun::new("git", "");
    let database_file = run.outside_the_search("git.kdbx");
    let stored = database(&address);
    fs::write(&database_file, &stored).unwrap();
    let path = database_file.display().to_string().replace('\\', "/");
    let config =
        format!("[vault]\nkind = \"keepass\"\npath = \"{path}\"\naccept_weak_kdf = true\n");
    fs::write(run.paths.config_file(), config).unwrap();
    // The `store` helper before the empty line would write the token to ~/.git-credentials.
    let git_config = run.outside_the_search("gitconfig");
    fs::write(
        &git_config,
        "[credential]\n    helper = store\n    helper =\n    helper = !chaveiro git-credential\n",
    )
    .unwrap();

    run.start_agent(AGENT_CHILD_TEST);
    run.dialog_types(MASTER_PASSWORD_VALUE);
    let repository = format!("{address}/repo.git");
    let listed = run.git(&git_config, &["ls-remote", &repository]);
    let standard_error = String::from_utf8_lossy(&listed.stderr);
    assert!(
        listed.status.success()
            && String::from_utf8_lossy(&listed.stdout).contains("refs/heads/main"),
        "(git ls-remote): expected the branch | received: {:?}; stderr: {standard_error}",
        listed.status.code()
    );

    let seen: Vec<Option<String>> = authorizations.try_iter().collect();
    let expected = format!("Basic {}", STANDARD.encode(format!("ana:{TOKEN_VALUE}")));
    assert!(
        seen.first() == Some(&None) && seen.get(1) == Some(&Some(expected)),
        "(requests): expected one without credentials, then the login's | received: {} requests",
        seen.len()
    );
    let questions = run.questions();
    assert_eq!(questions.len(), 1, "(questions asked): received: {questions:?}");
    assert!(
        !run.in_the_home_directory(".git-credentials"),
        "(~/.git-credentials): expected nothing saved | received: a file"
    );
    assert!(
        fs::read(&database_file).unwrap() == stored,
        "(database): expected it unchanged | received: other bytes"
    );
    run.stop_agent();
}
