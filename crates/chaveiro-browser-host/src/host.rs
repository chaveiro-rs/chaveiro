// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers the messages of one extension port, one at a time and in order, until the
//! browser closes it.
//!
//! One thread reads the browser and another waits for the agent, which may be asking the
//! user for minutes. So a browser that closes the port is noticed while a dialog is open:
//! the connection to the agent is ended then, and the agent takes its dialog away.

use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;

use chaveiro_platform::ipc::{Interrupter, Stream};
use chaveiro_platform::paths::Endpoint;
use chaveiro_proto::{
    AnswerDeadline, CallError, Client, ControlError, ErrorCode as AgentCode,
    Request as AgentRequest, Response as AgentResponse,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::frame::{self, FrameError};
use crate::message::{
    ErrorCode, HostError, Incoming, NEWEST_PROTOCOL, OLDEST_PROTOCOL, Outgoing, Request, Response,
};

/// Requests that wait while one is answered. An extension has no use for more: its popup
/// asks for the logins of one page while a fill is open.
const MAX_WAITING: usize = 8;

/// A lock whose data is good even after a panic elsewhere: each holder leaves it whole.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ends the connection to the agent once the browser is gone.
#[derive(Debug, Default)]
struct Hangup(Mutex<HangupState>);

#[derive(Debug, Default)]
struct HangupState {
    /// The browser closed the port.
    gone: bool,
    /// Ends the connection in use.
    connection: Option<Interrupter>,
}

impl Hangup {
    /// The browser is gone: fails the request in progress, and any connection made later.
    fn hang_up(&self) {
        let mut state = locked(&self.0);
        state.gone = true;
        // Dropped too: the agent sees the end once no handle of the connection is left.
        if let Some(connection) = state.connection.take() {
            connection.interrupt();
        }
    }

    fn is_gone(&self) -> bool {
        locked(&self.0).gone
    }

    /// Makes `connection` the one to end. False when the browser is gone already.
    fn watch(&self, connection: Interrupter) -> bool {
        let mut state = locked(&self.0);
        if !state.gone {
            state.connection = Some(connection);
        }
        !state.gone
    }

    /// The connection ended by itself.
    fn forget(&self) {
        locked(&self.0).connection = None;
    }
}

/// The host's connection to the agent, made when a request first needs it.
struct AgentLink<'a> {
    control: &'a Endpoint,
    hangup: &'a Hangup,
    client: Option<Client<Stream>>,
}

impl AgentLink<'_> {
    fn connect(&self) -> Result<Client<Stream>, HostError> {
        let unreachable = |error: io::Error| {
            HostError::new(
                ErrorCode::AgentUnreachable,
                format!("(agent): expected a connection | received: {error}"),
            )
        };
        let stream = Stream::connect(self.control).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => HostError::new(
                ErrorCode::AgentNotRunning,
                "(agent): expected it to run | received: nothing listens on its control endpoint",
            ),
            _ => unreachable(error),
        })?;
        if !self.hangup.watch(stream.interrupter().map_err(unreachable)?) {
            return Err(disconnected("the browser closed the port"));
        }
        let interrupter = stream.interrupter().map_err(unreachable)?;
        let deadline = AnswerDeadline::new("control endpoint", move || interrupter.interrupt());
        Ok(Client::with_answer_deadline(stream, deadline))
    }

    /// Asks the agent, over a new connection when there is none.
    fn call(
        &mut self,
        vault: Option<String>,
        request: &AgentRequest,
    ) -> Result<AgentResponse, HostError> {
        let mut client = match self.client.take() {
            Some(client) => client,
            None => self.connect()?,
        };
        client.name_vault(vault);
        let answer = client.call(request);
        if matches!(answer, Ok(_) | Err(CallError::Refused(_))) {
            self.client = Some(client);
        } else {
            self.hangup.forget();
        }
        answer.map_err(|error| match error {
            CallError::Refused(error) => refused(error),
            CallError::NoAnswer { .. } => HostError::new(
                ErrorCode::AgentUnreachable,
                "(agent): expected an answer in time | received: none",
            ),
            CallError::Io(_) | CallError::Closed => disconnected(&error.to_string()),
        })
    }

    /// The bytes to sign on this connection. One that ended while the port was idle, as
    /// after a restart of the agent, is replaced.
    fn challenge(&mut self) -> Result<AgentResponse, HostError> {
        let reused = self.client.is_some();
        match self.call(None, &AgentRequest::BrowserChallenge) {
            Err(error) if reused && error.code == ErrorCode::AgentDisconnected => {
                self.call(None, &AgentRequest::BrowserChallenge)
            }
            answer => answer,
        }
    }
}

fn disconnected(why: &str) -> HostError {
    HostError::new(
        ErrorCode::AgentDisconnected,
        format!("(agent): expected its connection open | received: {why}"),
    )
}

/// The agent's refusal, as the extension reads it.
fn refused(error: ControlError) -> HostError {
    let code = match error.code {
        // The host always sends the newest version it has, so an agent that knows neither
        // is one that was not restarted after an update.
        AgentCode::UnknownRequest | AgentCode::UnsupportedVersion => ErrorCode::AgentTooOld,
        AgentCode::NoVault => ErrorCode::NoVault,
        AgentCode::VaultLoggedOut => ErrorCode::VaultLoggedOut,
        AgentCode::VaultLocked => ErrorCode::VaultLocked,
        AgentCode::NotApproved => ErrorCode::NotApproved,
        AgentCode::NotAllowed => ErrorCode::NotAllowed,
        _ => ErrorCode::Failed,
    };
    HostError { code, message: error.message, reason: error.reason }
}

/// The version to speak with an extension that speaks `oldest` to `newest`.
fn agreed_protocol(oldest: u32, newest: u32) -> Result<u32, HostError> {
    let received = format!("{oldest} to {newest}");
    let expected = format!("{OLDEST_PROTOCOL} to {NEWEST_PROTOCOL}");
    let error = |code| {
        HostError::new(
            code,
            format!("(browser protocol): expected one of {expected} | received: {received}"),
        )
    };
    if oldest > newest {
        return Err(error(ErrorCode::Malformed));
    }
    if newest < OLDEST_PROTOCOL {
        return Err(error(ErrorCode::ExtensionTooOld));
    }
    if oldest > NEWEST_PROTOCOL {
        return Err(error(ErrorCode::HostTooOld));
    }
    Ok(newest.min(NEWEST_PROTOCOL))
}

/// Carries out one request after the other.
struct Port<'a> {
    agent: AgentLink<'a>,
    greeted: bool,
}

impl Port<'_> {
    fn answer(&mut self, incoming: Incoming) -> Result<Response, HostError> {
        let Incoming { vault, request, .. } = incoming;
        if !self.greeted && !matches!(request, Request::Hello { .. }) {
            return Err(HostError::new(
                ErrorCode::HelloFirst,
                "(browser message): expected hello first | received: another request",
            ));
        }
        let answer = match request {
            Request::Hello { oldest, newest } => {
                let protocol = agreed_protocol(oldest, newest)?;
                self.greeted = true;
                return Ok(Response::Hello { protocol, version: env!("CARGO_PKG_VERSION") });
            }
            Request::Challenge => self.agent.challenge(),
            Request::Pair { proof, profile } => {
                self.agent.call(vault, &AgentRequest::BrowserPair { proof, profile })
            }
            Request::Logins { proof, page } => {
                self.agent.call(vault, &AgentRequest::BrowserLogins { proof, page })
            }
            Request::Fill { proof, page, item } => {
                self.agent.call(vault, &AgentRequest::BrowserFill { proof, page, item })
            }
            Request::Unlock => {
                self.agent.call(vault, &AgentRequest::VaultUnlock)?;
                return Ok(Response::Unlocked);
            }
        }?;
        // Whether it answers the request it follows is not checked: the extension reads the
        // kind it asked for.
        match answer {
            AgentResponse::BrowserChallenge { challenge } => Ok(Response::Challenge { challenge }),
            AgentResponse::BrowserPaired(profile) => Ok(Response::Paired { profile }),
            AgentResponse::BrowserLogins { logins } => Ok(Response::Logins { logins }),
            AgentResponse::VaultCredential(credential) => Ok(Response::Credential {
                item: credential.item_id,
                username: credential.username,
                password: credential.password,
            }),
            _ => Err(HostError::new(
                ErrorCode::Failed,
                "(agent): expected the answer to a browser request | received: another",
            )),
        }
    }
}

/// The id of a message that is not a request, if it has one.
fn id_of(message: &[u8]) -> Option<u32> {
    #[derive(Deserialize)]
    struct Head {
        id: u32,
    }
    serde_json::from_slice::<Head>(message).ok().map(|head| head.id)
}

/// Sends one answer. A longer one than a browser takes is replaced by an error.
fn send(browser: &Mutex<impl Write>, id: Option<u32>, response: Response) -> io::Result<()> {
    let too_long = || {
        let message = format!(
            "(answer): expected at most {} bytes | received: more",
            frame::MAX_OUTGOING_LENGTH
        );
        Outgoing { id, response: Response::Error(HostError::new(ErrorCode::Failed, message)) }
    };
    let encoded = match frame::encode(&Outgoing { id, response })? {
        Some(encoded) => encoded,
        None => frame::encode(&too_long())?.unwrap_or_default(),
    };
    frame::write(&mut *locked(browser), &encoded)
}

/// Answers `messages` until there are no more, or the browser is gone.
fn answer_each(
    messages: &Receiver<Zeroizing<Vec<u8>>>,
    browser: &Mutex<impl Write>,
    control: &Endpoint,
    hangup: &Hangup,
) {
    let agent = AgentLink { control, hangup, client: None };
    let mut port = Port { agent, greeted: false };
    while let Ok(message) = messages.recv() {
        // A request left behind by a browser that is gone opens no dialog.
        if hangup.is_gone() {
            return;
        }
        let (id, answered) = match serde_json::from_slice::<Incoming>(&message) {
            Ok(incoming) => (Some(incoming.id), port.answer(incoming)),
            Err(error) => {
                let error = HostError::new(
                    ErrorCode::Malformed,
                    format!("(browser message): expected a request it knows | received: {error}"),
                );
                (id_of(&message), Err(error))
            }
        };
        if send(browser, id, answered.unwrap_or_else(Response::Error)).is_err() {
            return;
        }
    }
}

/// Speaks with the extension over `input` and `output` until the browser closes the port,
/// and with the agent on `control`.
///
/// # Errors
///
/// Why the messages of the browser could not be followed any more. The extension got the
/// reason too, if the browser still listened.
pub fn serve(
    mut input: impl Read,
    output: impl Write + Send,
    control: &Endpoint,
) -> Result<(), FrameError> {
    let browser = Mutex::new(output);
    let hangup = Hangup::default();
    thread::scope(|scope| {
        let (sender, messages) = mpsc::sync_channel(MAX_WAITING);
        let (browser, hangup) = (&browser, &hangup);
        scope.spawn(move || answer_each(&messages, browser, control, hangup));
        let result = loop {
            match frame::read(&mut input) {
                Ok(None) => break Ok(()),
                Ok(Some(message)) => match sender.try_send(message) {
                    Ok(()) => {}
                    Err(TrySendError::Full(message)) => {
                        let error = HostError::new(
                            ErrorCode::Busy,
                            format!(
                                "(browser message): expected at most {MAX_WAITING} waiting for \
                                 an answer | received: one more"
                            ),
                        );
                        if send(browser, id_of(&message), Response::Error(error)).is_err() {
                            break Ok(());
                        }
                    }
                    // The browser stopped listening.
                    Err(TrySendError::Disconnected(_)) => break Ok(()),
                },
                Err(error) => {
                    let told = HostError::new(ErrorCode::Malformed, error.to_string());
                    let _ = send(browser, None, Response::Error(told));
                    break Err(error);
                }
            }
        };
        hangup.hang_up();
        result
    })
}

#[cfg(test)]
mod tests;
