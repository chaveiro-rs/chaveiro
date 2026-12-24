// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers the messages of one extension port, one at a time and in order, until the
//! browser closes it or the agent is gone.
//!
//! A port has one connection to the agent, made when a request first needs it, and ends with
//! it. The proofs the extension made are good for that connection alone, and a host that
//! outlived the agent would keep its own file in use while an installer replaces it.
//!
//! One thread reads the browser and another waits for the agent, which may be asking the
//! user for minutes. So a browser that closes the port is noticed while a dialog is open:
//! the connection to the agent is ended then, and the agent takes its dialog away.

use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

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

/// How often an idle port looks whether the agent is still there.
const AGENT_CHECK_INTERVAL: Duration = Duration::from_millis(250);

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
}

/// The port's connection to the agent, made when a request first needs it.
struct AgentLink<'a> {
    control: &'a Endpoint,
    hangup: &'a Hangup,
    client: Option<Client<Stream>>,
    /// It could not be made, or it ended.
    lost: bool,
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

    /// Asks the agent. Any failure but a refusal ends the port.
    fn call(
        &mut self,
        vault: Option<String>,
        request: &AgentRequest,
    ) -> Result<AgentResponse, HostError> {
        let mut client = match self.client.take() {
            Some(client) => client,
            None => self.connect().inspect_err(|_| self.lost = true)?,
        };
        client.name_vault(vault);
        let answer = client.call(request);
        if matches!(answer, Ok(_) | Err(CallError::Refused(_))) {
            self.client = Some(client);
        } else {
            self.lost = true;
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

    /// Whether the agent went away, asked between two requests.
    fn is_lost(&self) -> bool {
        self.lost || self.client.as_ref().is_some_and(|client| client.get_ref().peer_has_hung_up())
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
        // The host is of the release that is installed, and ends with the agent. So an agent
        // that does not know its request or version was not restarted after an update.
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
            Request::Challenge => self.agent.call(None, &AgentRequest::BrowserChallenge),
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

/// Answers `messages` until there are no more, or the browser or the agent is gone.
fn answer_each(
    messages: &Receiver<Zeroizing<Vec<u8>>>,
    browser: &Mutex<impl Write>,
    control: &Endpoint,
    hangup: &Hangup,
) {
    let agent = AgentLink { control, hangup, client: None, lost: false };
    let mut port = Port { agent, greeted: false };
    while !port.agent.is_lost() {
        let message = match messages.recv_timeout(AGENT_CHECK_INTERVAL) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return,
        };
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

/// Hands each message of the browser to `sender` until the browser closes the port.
fn read_each(
    mut input: impl Read,
    sender: &SyncSender<Zeroizing<Vec<u8>>>,
    browser: &Mutex<impl Write>,
) -> Result<(), FrameError> {
    loop {
        let message = match frame::read(&mut input) {
            Ok(Some(message)) => message,
            Ok(None) => return Ok(()),
            Err(error) => {
                let told = HostError::new(ErrorCode::Malformed, error.to_string());
                let _ = send(browser, None, Response::Error(told));
                return Err(error);
            }
        };
        match sender.try_send(message) {
            Ok(()) => {}
            Err(TrySendError::Full(message)) => {
                let error = HostError::new(
                    ErrorCode::Busy,
                    format!(
                        "(browser message): expected at most {MAX_WAITING} waiting for an answer \
                         | received: one more"
                    ),
                );
                if send(browser, id_of(&message), Response::Error(error)).is_err() {
                    return Ok(());
                }
            }
            // The port ended on the other side.
            Err(TrySendError::Disconnected(_)) => return Ok(()),
        }
    }
}

/// Speaks with the extension over `input` and `output`, and with the agent on `control`,
/// until one of them is gone. When it is the agent, a thread stays behind that reads
/// `input`: nothing can wake it, so the program has to end.
///
/// # Errors
///
/// Why the messages of the browser could not be followed any more. The extension got the
/// reason too, if the browser still listened.
pub fn serve(
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
    control: &Endpoint,
) -> Result<(), FrameError> {
    let browser = Arc::new(Mutex::new(output));
    let hangup = Arc::new(Hangup::default());
    let (sender, messages) = mpsc::sync_channel(MAX_WAITING);
    let (told, ended) = mpsc::channel();
    {
        let (browser, hangup) = (Arc::clone(&browser), Arc::clone(&hangup));
        thread::Builder::new()
            .name("browser-reader".to_owned())
            .spawn(move || {
                let result = read_each(input, &sender, &browser);
                // Before the hang-up and the drop of `sender`, each of which ends the other side.
                let _ = told.send(result);
                hangup.hang_up();
            })
            .map_err(FrameError::Io)?;
    }
    answer_each(&messages, &browser, control, &hangup);
    ended.try_recv().unwrap_or(Ok(()))
}

#[cfg(test)]
mod tests;
