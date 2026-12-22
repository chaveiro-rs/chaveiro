// SPDX-License-Identifier: GPL-3.0-or-later

//! Asking the listener's socket for the agent's keys, the way `ssh-add -l` does, to tell
//! whether the whole path to the agent on Windows works. Listing keys never opens a
//! dialog.

use std::fmt;

use chaveiro_ssh_parse::wire::Reader;
use chaveiro_ssh_parse::{
    SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_REQUEST_IDENTITIES,
};

/// What the socket did when asked for the agent's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketAnswer {
    /// The agent listed this many keys.
    Keys(u32),
    /// The agent answered with a failure.
    Refused,
    /// The listener took the connection and closed it without an answer: the relay could
    /// not reach the agent.
    Closed,
    /// No listener could be reached, with the system's reason.
    NotListening(String),
    /// Something else went wrong, as described.
    Failed(String),
}

impl fmt::Display for SocketAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Keys(1) => f.write_str("answers; the agent lists 1 key"),
            Self::Keys(count) => write!(f, "answers; the agent lists {count} keys"),
            Self::Refused => f.write_str("answers, but the agent refused to list its keys"),
            Self::Closed => f.write_str(
                "the listener runs but could not reach the agent; is chaveiro-agent running on \
                 Windows? journalctl --user -u chaveiro-wsl says more",
            ),
            Self::NotListening(reason) => write!(f, "nothing listens there ({reason})"),
            Self::Failed(reason) => write!(f, "no answer ({reason})"),
        }
    }
}

/// The request `ssh-add -l` sends, framed.
#[must_use]
pub const fn identities_request() -> [u8; 5] {
    [0, 0, 0, 1, SSH_AGENTC_REQUEST_IDENTITIES]
}

/// Reads the body of the reply to [`identities_request`].
#[must_use]
pub fn answer_from_reply(body: &[u8]) -> SocketAnswer {
    let mut reader = Reader::new(body);
    match reader.u8("reply type") {
        Ok(SSH_AGENT_IDENTITIES_ANSWER) => match reader.u32("key count") {
            Ok(count) => SocketAnswer::Keys(count),
            Err(error) => SocketAnswer::Failed(error.to_string()),
        },
        Ok(SSH_AGENT_FAILURE) => SocketAnswer::Refused,
        Ok(other) => SocketAnswer::Failed(format!(
            "(reply type): expected {SSH_AGENT_IDENTITIES_ANSWER} or {SSH_AGENT_FAILURE} | \
             received: {other}"
        )),
        Err(error) => SocketAnswer::Failed(error.to_string()),
    }
}

/// What a connect to the socket that failed with `error` says: nothing listens, or, when
/// the connect timed out, something listens and takes no connection.
#[must_use]
pub fn answer_to_a_failed_connect(error: &std::io::Error) -> SocketAnswer {
    if error.kind() == std::io::ErrorKind::TimedOut {
        SocketAnswer::Failed(error.to_string())
    } else {
        SocketAnswer::NotListening(error.to_string())
    }
}

/// Connects to `socket`, asks for the agent's keys and reads the answer, waiting at most
/// `timeout` for each step, the connection included: a listener that hangs with its queue
/// full gives no answer rather than a probe that never returns.
#[cfg(unix)]
#[must_use]
pub fn probe_socket(socket: &std::path::Path, timeout: std::time::Duration) -> SocketAnswer {
    use std::io::Write;

    use chaveiro_platform::ipc::connect_unix_socket;
    use chaveiro_ssh_parse::read_frame;

    let mut stream = match connect_unix_socket(socket, timeout) {
        Ok(stream) => stream,
        Err(error) => return answer_to_a_failed_connect(&error),
    };
    let asked = stream
        .set_read_timeout(Some(timeout))
        .and_then(|()| stream.set_write_timeout(Some(timeout)))
        .and_then(|()| stream.write_all(&identities_request()));
    if let Err(error) = asked {
        return SocketAnswer::Failed(error.to_string());
    }
    let mut body = Vec::new();
    match read_frame(&mut stream, &mut body) {
        Ok(true) => answer_from_reply(&body),
        Ok(false) => SocketAnswer::Closed,
        Err(error) => SocketAnswer::Failed(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_are_read_as_keys_refusals_or_nonsense() {
        assert_eq!(answer_from_reply(&[12, 0, 0, 0, 2]), SocketAnswer::Keys(2));
        assert_eq!(answer_from_reply(&[5]), SocketAnswer::Refused);
        assert_eq!(
            answer_from_reply(&[6]),
            SocketAnswer::Failed("(reply type): expected 12 or 5 | received: 6".to_owned())
        );
        assert!(
            matches!(answer_from_reply(&[12, 0]), SocketAnswer::Failed(_)),
            "(short identities answer): expected a failure"
        );
        assert!(matches!(answer_from_reply(&[]), SocketAnswer::Failed(_)));
    }

    #[test]
    fn answers_read_as_sentences() {
        assert_eq!(SocketAnswer::Keys(1).to_string(), "answers; the agent lists 1 key");
        assert_eq!(SocketAnswer::Keys(0).to_string(), "answers; the agent lists 0 keys");
        assert!(SocketAnswer::Closed.to_string().contains("chaveiro-agent running on Windows"));
        assert_eq!(
            SocketAnswer::NotListening("refused".to_owned()).to_string(),
            "nothing listens there (refused)"
        );
    }

    #[test]
    fn a_connect_that_timed_out_is_no_answer_and_others_are_nothing_listening() {
        use std::io::{Error, ErrorKind};

        let full = Error::new(ErrorKind::TimedOut, "its queue of connections stayed full");
        assert_eq!(
            answer_to_a_failed_connect(&full),
            SocketAnswer::Failed("its queue of connections stayed full".to_owned()),
            "(connect timed out): expected a listener that gives no answer"
        );
        let absent = Error::new(ErrorKind::NotFound, "No such file or directory");
        assert_eq!(
            answer_to_a_failed_connect(&absent),
            SocketAnswer::NotListening("No such file or directory".to_owned())
        );
    }

    #[test]
    fn the_request_is_one_identities_frame() {
        assert_eq!(identities_request(), [0, 0, 0, 1, 11]);
    }

    #[cfg(unix)]
    mod socket {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::path::PathBuf;
        use std::time::Duration;
        use std::{fs, thread};

        use chaveiro_platform::paths::Paths;
        use chaveiro_platform::scratch_directory::ScratchDirectory;

        use super::super::*;

        /// A socket in a fresh directory that answers one connection with `reply`, or
        /// closes it unanswered when `reply` is empty, like a listener whose relay cannot
        /// reach the agent.
        struct FakeListenerSocket {
            /// Holds the socket, and takes it away when the fake is dropped.
            _directory: ScratchDirectory,
            socket: PathBuf,
            server: Option<thread::JoinHandle<Vec<u8>>>,
        }

        impl FakeListenerSocket {
            fn answering(label: &str, reply: &'static [u8]) -> Self {
                let directory = ScratchDirectory::under(
                    &Paths::sandbox_base_directory(),
                    &format!("wsl-probe-{label}"),
                );
                fs::create_dir_all(directory.path()).unwrap();
                let socket = directory.path().join("agent.sock");
                let listener = UnixListener::bind(&socket).unwrap();
                let server = thread::spawn(move || {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut request = [0_u8; 5];
                    stream.read_exact(&mut request).unwrap();
                    stream.write_all(reply).unwrap();
                    request.to_vec()
                });
                Self { _directory: directory, socket, server: Some(server) }
            }

            /// What the client sent.
            fn request(mut self) -> Vec<u8> {
                self.server.take().unwrap().join().unwrap()
            }
        }

        #[test]
        fn a_listener_that_reaches_the_agent_reports_its_keys() {
            let fake = FakeListenerSocket::answering("keys", &[0, 0, 0, 5, 12, 0, 0, 0, 3]);
            assert_eq!(probe_socket(&fake.socket, Duration::from_secs(5)), SocketAnswer::Keys(3));
            assert_eq!(fake.request(), identities_request());
        }

        #[test]
        fn a_listener_that_cannot_reach_the_agent_closes_unanswered() {
            let fake = FakeListenerSocket::answering("closed", &[]);
            assert_eq!(probe_socket(&fake.socket, Duration::from_secs(5)), SocketAnswer::Closed);
        }

        #[test]
        fn no_listener_is_reported_with_the_reason() {
            let nowhere = std::env::temp_dir().join("chaveiro-wsl-probe-test-nothing.sock");
            assert!(
                matches!(
                    probe_socket(&nowhere, Duration::from_secs(1)),
                    SocketAnswer::NotListening(_)
                ),
                "(probe of {nowhere:?}): expected nothing listening"
            );
        }
    }
}
