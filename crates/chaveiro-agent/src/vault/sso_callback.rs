// SPDX-License-Identifier: GPL-3.0-or-later

//! The loopback listener the browser comes back to after single sign-on.
//!
//! It serves one answer: the first request that carries this sign-in's `state`. Any
//! program on the machine can reach the port, so every other request is turned away and
//! the wait goes on. The code the answer carries is of no use without the PKCE verifier,
//! which never leaves the agent, and it reaches no log.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_platform::web_address::{AddressOpener, SystemOpener};
use chaveiro_vault::api::SSO_REDIRECT_PORTS;
use zeroize::Zeroizing;

/// How long the browser has to come back.
pub const SIGN_IN_TIME_LIMIT: Duration = Duration::from_secs(5 * 60);

/// Largest request head read from a connection.
const REQUEST_LIMIT: usize = 16 * 1024;

/// How long one connection has to send its request, so that a silent one does not hold
/// the listener.
const REQUEST_TIME_LIMIT: Duration = Duration::from_secs(2);

/// Between two looks for a connection, and for a caller that gave up.
const POLL: Duration = Duration::from_millis(50);

/// How single sign-on reaches the browser and hears back from it. Tests replace the
/// parts; the default is the system's browser and the ports the servers register.
#[derive(Clone)]
pub struct SsoBrowser {
    /// Opens the server's sign-in page.
    pub opener: Arc<dyn AddressOpener>,
    /// The loopback ports to listen on, the first that is free.
    pub ports: Vec<u16>,
    /// How long the browser has to come back.
    pub time_limit: Duration,
}

impl Default for SsoBrowser {
    fn default() -> Self {
        Self {
            opener: Arc::new(SystemOpener),
            ports: SSO_REDIRECT_PORTS.to_vec(),
            time_limit: SIGN_IN_TIME_LIMIT,
        }
    }
}

impl std::fmt::Debug for SsoBrowser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsoBrowser")
            .field("ports", &self.ports)
            .field("time_limit", &self.time_limit)
            .finish_non_exhaustive()
    }
}

/// Why the browser brought no code back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CallbackError {
    /// The server answered with an OAuth error instead of a code.
    Refused(String),
    /// The time limit passed.
    TimedOut,
    /// The caller that asked for the login went away.
    Abandoned,
    /// The system opened no browser.
    NoBrowser(String),
    /// The listener failed.
    Io(String),
}

impl std::fmt::Display for CallbackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(reason) => {
                write!(f, "(browser sign-in): expected a code | received: the error {reason:?}")
            }
            Self::TimedOut => f.write_str(
                "(browser sign-in): expected the browser to come back in time | received: \
                 nothing; log in again",
            ),
            Self::Abandoned => f.write_str(
                "(browser sign-in): expected the caller to wait | received: a closed connection",
            ),
            Self::NoBrowser(error) => write!(
                f,
                "expected a web browser to open | received: {error}; single sign-on needs a \
                 desktop session where the agent runs"
            ),
            Self::Io(error) => {
                write!(f, "(browser sign-in): expected a listener on loopback | received: {error}")
            }
        }
    }
}

/// The listener of one sign-in, bound before the server is asked for its address.
pub(crate) struct CallbackListener {
    /// `127.0.0.1`, and `::1` where the system has it: a browser may take `localhost`
    /// for either.
    listeners: Vec<TcpListener>,
    port: u16,
}

impl CallbackListener {
    /// Binds the first of `ports` that is free on loopback.
    pub(crate) fn bind(ports: &[u16]) -> Result<Self, CallbackError> {
        let mut last = None;
        for &port in ports {
            let first = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
                Ok(listener) => listener,
                Err(error) => {
                    last = Some(error);
                    continue;
                }
            };
            let port = first.local_addr().map_err(io_error)?.port();
            let mut listeners = vec![first];
            match TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, port))) {
                Ok(listener) => listeners.push(listener),
                // Someone else's on `::1` would get the browser first.
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                    last = Some(error);
                    continue;
                }
                // No IPv6 loopback on this system.
                Err(_) => {}
            }
            for listener in &listeners {
                listener.set_nonblocking(true).map_err(io_error)?;
            }
            return Ok(Self { listeners, port });
        }
        Err(CallbackError::Io(format!(
            "no free port among {ports:?}: {}",
            last.map_or_else(|| "none given".to_owned(), |error| error.to_string())
        )))
    }

    /// What the server has to send the browser back to.
    pub(crate) fn redirect_uri(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// Waits for the browser to come back with `state`, and returns its code, unless
    /// `interrupted` names a reason to give up. The listener closes when this returns.
    pub(crate) fn wait(
        self,
        state: &str,
        time_limit: Duration,
        interrupted: &dyn Fn() -> Option<CallbackError>,
    ) -> Result<Zeroizing<String>, CallbackError> {
        let deadline = Instant::now() + time_limit;
        loop {
            let mut served = false;
            for listener in &self.listeners {
                match listener.accept() {
                    Ok((stream, _)) => {
                        served = true;
                        if let Some(answer) = serve(stream, state) {
                            return answer;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    // A connection that went away before it was taken.
                    Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => {}
                    Err(error) => return Err(io_error(error)),
                }
            }
            if let Some(error) = interrupted() {
                return Err(error);
            }
            if Instant::now() >= deadline {
                return Err(CallbackError::TimedOut);
            }
            if !served {
                thread::sleep(POLL);
            }
        }
    }
}

fn io_error(error: io::Error) -> CallbackError {
    CallbackError::Io(error.to_string())
}

/// Reads one request and answers it; `Some` when it was this sign-in's answer.
fn serve(mut stream: TcpStream, state: &str) -> Option<Result<Zeroizing<String>, CallbackError>> {
    let answer = read_request_line(&mut stream).and_then(|line| answer_of(&line, state));
    let (status, text) = match &answer {
        Some(Ok(_)) => ("200 OK", "Signed in. Close this tab and go back to chaveiro."),
        Some(Err(_)) => ("200 OK", "The sign-in failed. Close this tab and go back to chaveiro."),
        None => ("404 Not Found", "Nothing here."),
    };
    // Nothing of the request goes into the page.
    let body = format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>chaveiro</title>\
         <p>{text}</p></html>"
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // A browser that left still had its say.
    let _ = stream.write_all(response.as_bytes());
    answer
}

/// The first line of a request, once its whole head has arrived.
fn read_request_line(stream: &mut TcpStream) -> Option<Zeroizing<String>> {
    // An accepted stream inherits the listener's mode on some systems.
    stream.set_nonblocking(false).ok()?;
    stream.set_write_timeout(Some(REQUEST_TIME_LIMIT)).ok()?;
    let deadline = Instant::now() + REQUEST_TIME_LIMIT;
    let mut head = Zeroizing::new(vec![0_u8; REQUEST_LIMIT]);
    let mut length = 0;
    while !head.get(..length)?.windows(4).any(|window| window == b"\r\n\r\n") {
        let left = deadline.checked_duration_since(Instant::now())?;
        stream.set_read_timeout(Some(left.max(Duration::from_millis(1)))).ok()?;
        let read = stream.read(head.get_mut(length..)?).ok()?;
        if read == 0 {
            return None;
        }
        length += read;
    }
    let line = head.get(..length)?.split(|&byte| byte == b'\r').next()?;
    Some(Zeroizing::new(std::str::from_utf8(line).ok()?.to_owned()))
}

/// What `line`, a request line, says about the sign-in of `state`; `None` for anything
/// that is not its answer.
fn answer_of(line: &str, state: &str) -> Option<Result<Zeroizing<String>, CallbackError>> {
    let mut parts = line.split(' ');
    if parts.next()? != "GET" {
        return None;
    }
    let query = parts.next()?.strip_prefix("/?")?;
    let value = |name: &str| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| Zeroizing::new(value.into_owned()))
    };
    if value("state")?.as_str() != state {
        return None;
    }
    if let Some(error) = value("error") {
        let shown = error.chars().filter(|character| !character.is_control()).take(80).collect();
        return Some(Err(CallbackError::Refused(shown)));
    }
    value("code").filter(|code| !code.is_empty()).map(Ok)
}

#[cfg(test)]
mod tests;
