// SPDX-License-Identifier: GPL-3.0-or-later

//! The program as a browser starts it.

use std::io::{Read as _, Write as _};
use std::process::{Command, Stdio};

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_chaveiro-browser-host"))
}

#[test]
fn it_says_its_version() {
    let output = program().arg("--version").output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        concat!("chaveiro-browser-host ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn it_answers_a_browser_whatever_its_arguments_and_ends_with_the_port() {
    let mut child = program()
        .args(["chrome-extension://abcdefghijklmnopabcdefghijklmnop/", "--parent-window=0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let hello = br#"{"id":1,"request":"hello","oldest":1,"newest":1}"#;
    let mut input = child.stdin.take().unwrap();
    input.write_all(&u32::try_from(hello.len()).unwrap().to_ne_bytes()).unwrap();
    input.write_all(hello).unwrap();
    // Read before the port closes: the host drops what a browser that is gone asked.
    let mut output = child.stdout.take().unwrap();
    let mut length = [0; 4];
    output.read_exact(&mut length).unwrap();
    let mut body = vec![0; u32::from_ne_bytes(length) as usize];
    output.read_exact(&mut body).unwrap();
    let text = String::from_utf8_lossy(&body);
    assert!(text.starts_with(r#"{"id":1,"response":"hello","protocol":1,"#), "received: {text}");

    drop(input);
    let status = child.wait().unwrap();
    assert!(status.success(), "received: {status}");
    assert_eq!(output.read(&mut length).unwrap(), 0, "expected one answer and nothing else");
}
