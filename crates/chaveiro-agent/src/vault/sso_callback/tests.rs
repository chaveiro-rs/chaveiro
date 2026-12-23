// SPDX-License-Identifier: GPL-3.0-or-later

use std::net::Shutdown;
use std::thread::JoinHandle;

use super::*;

/// Sends `request` to the listener on `port` and reads the status line of the answer.
fn send(port: u16, request: &str) -> String {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer.lines().next().unwrap_or_default().to_owned()
}

fn get(port: u16, target: &str) -> String {
    send(port, &format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n"))
}

fn waiting(state: &'static str) -> (u16, JoinHandle<Result<Zeroizing<String>, CallbackError>>) {
    let listener = CallbackListener::bind(&[0]).unwrap();
    let port = listener.port;
    let wait = thread::spawn(move || listener.wait(state, Duration::from_secs(30), &|| None));
    (port, wait)
}

#[test]
fn only_the_request_with_this_sign_ins_state_is_the_answer() {
    let (port, wait) = waiting("mine");
    for target in ["/", "/favicon.ico", "/?code=x", "/?code=x&state=other", "/?state=mine"] {
        assert_eq!(get(port, target), "HTTP/1.1 404 Not Found", "(request {target})");
    }
    assert_eq!(send(port, "POST /?code=x&state=mine HTTP/1.1\r\n\r\n"), "HTTP/1.1 404 Not Found");
    // A connection that says nothing does not hold the listener.
    let silent = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
    silent.shutdown(Shutdown::Write).unwrap();

    assert_eq!(get(port, "/?code=a%2Bb&state=mine&iss=x"), "HTTP/1.1 200 OK");
    assert_eq!(wait.join().unwrap().unwrap().as_str(), "a+b");
    assert!(
        TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_err(),
        "expected the listener closed after its one answer"
    );
}

#[test]
fn an_error_from_the_server_ends_the_wait() {
    let (port, wait) = waiting("mine");
    assert_eq!(get(port, "/?error=access_denied&state=mine"), "HTTP/1.1 200 OK");
    assert_eq!(wait.join().unwrap(), Err(CallbackError::Refused("access_denied".into())));
}

#[test]
fn the_wait_ends_at_the_time_limit_and_when_the_caller_leaves() {
    let listener = CallbackListener::bind(&[0]).unwrap();
    let timed_out = listener.wait("mine", Duration::from_millis(100), &|| None);
    assert_eq!(timed_out, Err(CallbackError::TimedOut));

    let listener = CallbackListener::bind(&[0]).unwrap();
    let left = || Some(CallbackError::Abandoned);
    let abandoned = listener.wait("mine", Duration::from_secs(30), &left);
    assert_eq!(abandoned, Err(CallbackError::Abandoned));
}

#[test]
fn a_taken_port_is_passed_over_and_no_free_one_is_an_error() {
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let taken = held.local_addr().unwrap().port();

    let listener = CallbackListener::bind(&[taken, 0]).unwrap();
    assert_ne!(listener.port, taken);
    assert_eq!(listener.redirect_uri(), format!("http://localhost:{}", listener.port));

    let Err(error) = CallbackListener::bind(&[taken]) else {
        panic!("expected no listener on a taken port");
    };
    assert!(error.to_string().contains(&taken.to_string()), "received: {error}");
}
