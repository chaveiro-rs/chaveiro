// SPDX-License-Identifier: GPL-3.0-or-later

//! The client side of a control connection: calls, the time an answer may take, and the
//! subscription to events.

use std::fmt;
use std::io::{self, Read, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use chaveiro_prompt_proto::wiped_json;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};

use crate::request::{AnswerWait, Request};
use crate::response::{ControlError, Event, Response};
use crate::terminal::{TerminalAnswer, TerminalAsk};
use crate::wire::{WipingBufReader, invalid, is_false, read_line, read_response, write_line};
use crate::{MAX_RESPONSE_LENGTH, PROTOCOL_VERSION};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// A request as it travels: the version and what the client offers, beside the request's
/// own fields.
#[derive(Serialize)]
struct OutgoingRequest<'a> {
    version: u32,
    #[serde(skip_serializing_if = "is_false")]
    terminal: bool,
    /// Sent only beside `terminal`, by a client that honors a [`TerminalAsk::confirm_word`].
    #[serde(skip_serializing_if = "is_false")]
    terminal_confirm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<&'a str>,
    #[serde(flatten)]
    request: &'a Request,
}

/// Why a call did not return a result.
#[derive(Debug)]
pub enum CallError {
    /// The connection failed, or the daemon sent something this version cannot read.
    Io(io::Error),
    /// The daemon closed the connection without answering.
    Closed,
    /// The daemon answered that it did not carry the request out.
    Refused(ControlError),
    /// No answer came within the request's [`AnswerWait`]: the daemon hangs. The
    /// connection is of no further use.
    NoAnswer {
        /// Where the daemon was reached, as [`AnswerDeadline::new`] was told.
        daemon: String,
        /// How long the client waited.
        waited: Duration,
    },
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Closed => f.write_str(
                "(control response): expected an answer | received: the daemon closed the connection",
            ),
            Self::Refused(error) => write!(f, "{error}"),
            Self::NoAnswer { daemon, waited } => write!(
                f,
                "(agent at {daemon}): expected an answer within {}s | received: none; if it \
                 hangs, `chaveiro stop --force` ends it",
                waited.as_secs_f32()
            ),
        }
    }
}

/// Bounds the wait of a [`Client`] for each answer by the request's [`AnswerWait`]: an
/// answer that is late is given up on by making the stream's I/O fail.
///
/// A timer thread runs for each bounded call. When the time is up it calls `interrupt`,
/// which must make the read or write in progress on the stream fail, and every later one:
/// a blocked read cannot be woken any other way on every system.
pub struct AnswerDeadline {
    daemon: String,
    interrupt: Arc<dyn Fn() + Send + Sync>,
    /// Caps every bounded wait, so that a test of the timeout takes a fraction of a second.
    #[cfg(test)]
    cap: Option<Duration>,
}

impl AnswerDeadline {
    /// A deadline for the connection to the daemon at `daemon`, named in the error, which
    /// `interrupt` ends.
    pub fn new(daemon: impl Into<String>, interrupt: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            daemon: daemon.into(),
            interrupt: Arc::new(interrupt),
            #[cfg(test)]
            cap: None,
        }
    }

    /// How long a call of `request` may wait; `None` for no bound.
    fn wait_for(&self, request: &Request) -> Option<Duration> {
        let AnswerWait::Within(wait) = request.answer_wait() else { return None };
        #[cfg(test)]
        let wait = self.cap.map_or(wait, |cap| wait.min(cap));
        Some(wait)
    }
}

impl fmt::Debug for AnswerDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerDeadline").field("daemon", &self.daemon).finish_non_exhaustive()
    }
}

/// Where an [`AnswerClock`] stands. The timer thread and the call each change it under
/// the lock, so exactly one of them decides how the call ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockState {
    Running,
    Stopped,
    RanOut,
}

/// The timer of one bounded call.
struct AnswerClock {
    state: Arc<Mutex<ClockState>>,
    /// Dropped to wake the timer thread, which then ends without interrupting.
    _wake: mpsc::Sender<()>,
}

impl AnswerClock {
    /// Starts a thread that calls `interrupt` once `wait` has passed, unless the clock is
    /// stopped or dropped first.
    fn start(wait: Duration, interrupt: Arc<dyn Fn() + Send + Sync>) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(ClockState::Running));
        let (wake, woken) = mpsc::channel::<()>();
        let timer_state = Arc::clone(&state);
        thread::Builder::new().name("answer-deadline".to_owned()).spawn(move || {
            if woken.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                return;
            }
            let mut state = timer_state.lock().unwrap_or_else(PoisonError::into_inner);
            if *state == ClockState::Running {
                *state = ClockState::RanOut;
                drop(state);
                interrupt();
            }
        })?;
        Ok(Self { state, _wake: wake })
    }

    /// Stops the clock. Returns whether it ran out first, in which case the stream was
    /// interrupted, whatever the call got.
    fn stop(self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ran_out = *state == ClockState::RanOut;
        *state = ClockState::Stopped;
        ran_out
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Says, without reading or blocking, whether a read of the stream would return at once:
/// bytes are waiting, or the peer hung up. [`Client::call_answering`] needs it to notice a
/// daemon that stopped waiting for an answer.
pub type InputPending<'a, S> = &'a (dyn Fn(&S) -> bool + Sync);

/// Says whether the daemon stopped waiting for the answer to the open question. See
/// [`Client::call_answering`]. Callable from any thread.
pub type DaemonGaveUp<'a> = &'a (dyn Fn() -> bool + Sync);

/// The client side of a control connection.
#[derive(Debug)]
pub struct Client<S: Read + Write> {
    stream: WipingBufReader<S>,
    deadline: Option<AnswerDeadline>,
    /// The vault each request names, see [`Client::name_vault`].
    vault: Option<String>,
}

impl<S: Read + Write> Client<S> {
    /// Speaks the protocol over `stream`, waiting for each answer as long as it takes.
    pub fn new(stream: S) -> Self {
        Self { stream: WipingBufReader::new(stream), deadline: None, vault: None }
    }

    /// Speaks the protocol over `stream`, giving up on an answer that takes longer than
    /// its request's [`AnswerWait`]: see [`AnswerDeadline`].
    pub fn with_answer_deadline(stream: S, deadline: AnswerDeadline) -> Self {
        Self { stream: WipingBufReader::new(stream), deadline: Some(deadline), vault: None }
    }

    /// Names `vault` in every request sent from now on, or none with `None`. A daemon
    /// reads the name only when it lists [`capability::VAULT_NAMES`], and only for vault
    /// requests; one older than that answers for its one vault, so the caller checks
    /// first.
    pub fn name_vault(&mut self, vault: Option<String>) {
        self.vault = vault;
    }

    /// The vault [`Client::name_vault`] named.
    #[must_use]
    pub fn named_vault(&self) -> Option<&str> {
        self.vault.as_deref()
    }

    /// The stream, to look at while no request is in progress.
    pub const fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }

    /// Ends the conversation and gives the stream back.
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }

    /// Runs `exchange`, the sending of `request` and the reading of its answer, within
    /// the request's [`AnswerWait`] when the client has a deadline.
    fn within_deadline<T>(
        &mut self,
        request: &Request,
        exchange: impl FnOnce(&mut Self) -> Result<T, CallError>,
    ) -> Result<T, CallError> {
        let Some((daemon, wait, clock)) = self.deadline.as_ref().and_then(|deadline| {
            let wait = deadline.wait_for(request)?;
            let clock = AnswerClock::start(wait, Arc::clone(&deadline.interrupt));
            Some((deadline.daemon.clone(), wait, clock))
        }) else {
            return exchange(self);
        };
        let clock = clock?;
        let result = exchange(self);
        // Late is late, even when the answer slipped in as the clock ran out: the stream
        // was interrupted either way.
        if clock.stop() {
            return Err(CallError::NoAnswer { daemon, waited: wait });
        }
        result
    }

    /// Writes the line of `request`, naming the vault this client names. `terminal` offers
    /// to ask the user in this client's terminal, the [`TerminalAsk::confirm_word`] step
    /// included: a client that offers it must honor that word.
    pub(super) fn send(&mut self, request: &Request, terminal: bool) -> io::Result<()> {
        write_line(
            self.stream.get_mut(),
            &OutgoingRequest {
                version: PROTOCOL_VERSION,
                terminal,
                terminal_confirm: terminal,
                vault: self.vault.as_deref(),
                request,
            },
        )
    }

    /// Sends `request` and waits for its answer.
    ///
    /// # Errors
    ///
    /// [`CallError::Refused`] when the daemon answers with an error, so a returned
    /// [`Response`] is never [`Response::Error`]. [`CallError::NoAnswer`] when the client
    /// has an [`AnswerDeadline`] and the answer is late.
    pub fn call(&mut self, request: &Request) -> Result<Response, CallError> {
        self.within_deadline(request, |client| {
            client.send(request, false)?;
            refused_as_error(read_response(&mut client.stream)?)
        })
    }

    /// Like [`Client::call`], offering the daemon to ask the user in this client's
    /// terminal: `answer` is called with each [`TerminalAsk`] and its reply sent back.
    ///
    /// `answer` also gets a [`DaemonGaveUp`] check, built on `input_pending`, which turns
    /// true once the daemon sent something or hung up while the question is open. The
    /// daemon sends nothing while it waits for an answer, so that means it stopped waiting
    /// (it timed out, or the request was cancelled) and the question should be abandoned.
    ///
    /// # Errors
    ///
    /// As [`Client::call`].
    pub fn call_answering(
        &mut self,
        request: &Request,
        input_pending: InputPending<'_, S>,
        answer: &mut dyn FnMut(&TerminalAsk, DaemonGaveUp<'_>) -> TerminalAnswer,
    ) -> Result<Response, CallError>
    where
        S: Sync,
    {
        self.within_deadline(request, |client| {
            // `answer` gets every ask whole, so it can honor the confirm word.
            client.send(request, true)?;
            loop {
                let Some(line) =
                    read_line(&mut client.stream, MAX_RESPONSE_LENGTH, "control response")?
                else {
                    return Err(CallError::Closed);
                };
                match decode_daemon_line(&line)? {
                    DaemonLine::Ask(ask) => {
                        let stream = &client.stream;
                        let gave_up =
                            || !stream.buffer().is_empty() || input_pending(stream.get_ref());
                        let reply = answer(&ask, &gave_up);
                        // A daemon that gave up waiting has sent its response and closed
                        // the connection; the write then fails and the read below finds
                        // the response all the same.
                        let _ = write_line(client.stream.get_mut(), &reply);
                    }
                    DaemonLine::Response(response) => return refused_as_error(Some(response)),
                }
            }
        })
    }

    /// Turns the connection into a subscription to the daemon's events.
    ///
    /// # Errors
    ///
    /// As [`Client::call`]: [`ErrorCode::UnknownRequest`] from a daemon older than events,
    /// and an [`io::ErrorKind::InvalidData`] error when the answer is not
    /// [`Response::Watching`].
    pub fn watch(mut self) -> Result<Watch<S>, CallError> {
        match self.call(&Request::Watch)? {
            Response::Watching { window } => Ok(Watch { stream: self.stream, window }),
            other => Err(CallError::Io(invalid(format!(
                "(watch): expected the answer \"watching\" | received: {other:?}"
            )))),
        }
    }
}

/// A connection that receives the daemon's events. See [Events](crate#events).
#[derive(Debug)]
pub struct Watch<S: Read + Write> {
    stream: WipingBufReader<S>,
    window: bool,
}

impl<S: Read + Write> Watch<S> {
    /// Whether the daemon took this client for its own window. See
    /// [`Response::Watching`].
    #[must_use]
    pub const fn is_window(&self) -> bool {
        self.window
    }

    /// Waits for the next event. `Ok(None)` when the daemon closed the connection: it is
    /// ending, or it dropped a subscriber that fell behind.
    ///
    /// # Errors
    ///
    /// The connection failed, or a line is not an event of any version.
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        let Some(line) = read_line(&mut self.stream, MAX_RESPONSE_LENGTH, "control event")? else {
            return Ok(None);
        };
        wiped_json::from_slice(&line).map(Some).map_err(|error| {
            invalid(format!("(control event): expected {{\"event\":...}} | received: {error}"))
        })
    }
}

fn refused_as_error(response: Option<Response>) -> Result<Response, CallError> {
    match response {
        Some(Response::Error(error)) => Err(CallError::Refused(error)),
        Some(response) => Ok(response),
        None => Err(CallError::Closed),
    }
}

/// A line from the daemon to a client that offered its terminal.
enum DaemonLine {
    Ask(TerminalAsk),
    Response(Response),
}

/// Tells an ask from a response by its `ask` field, which no response has.
#[derive(Deserialize)]
struct DaemonLineHead {
    ask: Option<IgnoredAny>,
}

fn decode_daemon_line(line: &[u8]) -> io::Result<DaemonLine> {
    let unreadable = |error: serde_json::Error| {
        invalid(format!(
            "(control response): expected a response or an ask this version knows | received: {error}"
        ))
    };
    let head: DaemonLineHead = wiped_json::from_slice(line).map_err(unreadable)?;
    if head.ask.is_some() {
        wiped_json::from_slice(line).map(DaemonLine::Ask).map_err(unreadable)
    } else {
        wiped_json::from_slice(line).map(DaemonLine::Response).map_err(unreadable)
    }
}

#[cfg(test)]
mod tests;
