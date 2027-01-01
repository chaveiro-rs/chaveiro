// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon as the window sees it: something that answers control requests.
//!
//! [`ControlDaemon`] is the real one, over the control endpoint. The fixture mode puts
//! `fixture::FixtureDaemon` in its place, so every screen can be shown without an agent or
//! a server. That one exists only with the `fixtures` feature.

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use chaveiro_i18n::tr;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Endpoint;
use chaveiro_proto::{
    AnswerDeadline, CallError, Client, ControlError, ErrorCode, Event, Request, Response, Watch,
};

use crate::view::Tone;

/// Why a request got no answer to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonError {
    /// Nothing listens on the control endpoint: the agent is not running.
    NotRunning {
        /// Where the window looked for it.
        endpoint: String,
    },
    /// The agent answered that it did not carry the request out.
    Refused(ControlError),
    /// The agent took no connection, or gave no answer, in the time a client waits for
    /// one: it hangs, or is suspended. The message names what was waited for.
    NoAnswer(String),
    /// The connection failed, or the answer could not be read, once the request may have
    /// been sent.
    Failed(String),
    /// The request was not sent: no connection was made, or the daemon cannot take it.
    /// Nothing reached the agent.
    NotSent(String),
}

impl DaemonError {
    /// The tone of the notice that reports it: saying no in the agent's dialog is no failure.
    #[must_use]
    pub fn tone(&self) -> Tone {
        match self {
            Self::Refused(refusal) if refusal.code == ErrorCode::NotApproved => Tone::Neutral,
            _ => Tone::Danger,
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRunning { endpoint } => {
                write!(
                    f,
                    "(control endpoint {endpoint}): expected the agent | received: nothing listens"
                )
            }
            Self::Refused(error) => write!(f, "{error}"),
            Self::NoAnswer(message) | Self::Failed(message) | Self::NotSent(message) => {
                f.write_str(message)
            }
        }
    }
}

impl std::error::Error for DaemonError {}

/// Something that answers control requests. Calls block until the answer comes, which for a
/// request that opens one of the daemon's dialogs is when the user has answered it; the
/// window makes them on threads of their own.
pub trait Daemon: Send + Sync {
    /// Sends `request` and waits for its answer. A returned [`Response`] is never
    /// [`Response::Error`]: that is [`DaemonError::Refused`].
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    fn call(&self, request: &Request) -> Result<Response, DaemonError>;

    /// As [`Daemon::call`], for the vault called `vault` of a daemon that serves several
    /// (see [`chaveiro_proto::Client::name_vault`]). A daemon that cannot name a vault
    /// refuses rather than send the request to another one.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    fn call_in_vault(&self, vault: &str, request: &Request) -> Result<Response, DaemonError> {
        let _ = request;
        Err(DaemonError::NotSent(format!(
            "(vault {vault:?}): expected a daemon that serves several vaults | received: one \
             that serves one; nothing was sent"
        )))
    }

    /// As [`Daemon::call`], but once connected it waits for the answer as long as it
    /// takes. For the window's poll, which says by itself when the agent is late and then
    /// keeps waiting on this one connection: on Windows each new connection to an agent
    /// that hangs keeps one of its four pipe instances taken.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`]: [`DaemonError::NoAnswer`] when the agent takes no connection in
    /// time.
    fn call_unbounded(&self, request: &Request) -> Result<Response, DaemonError> {
        self.call(request)
    }

    /// Subscribes to the daemon's events on a connection of its own. A daemon older than
    /// events refuses with [`chaveiro_proto::ErrorCode::UnknownRequest`].
    ///
    /// # Errors
    ///
    /// See [`DaemonError`].
    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError>;

    /// As [`Daemon::call`], for a request that waits on the daemon's dialog and that the
    /// user may withdraw meanwhile: [`Withdrawal::withdraw`] hangs up, which the daemon
    /// takes as the question cancelled and closes its dialog. A daemon that cannot hang up
    /// answers as [`Daemon::call`] does, and the window ignores the late answer. With
    /// `vault`, the request is for that vault, as [`Daemon::call_in_vault`] sends it.
    ///
    /// # Errors
    ///
    /// See [`DaemonError`]; a withdrawn call fails however the connection ended.
    fn call_withdrawable(
        &self,
        vault: Option<&str>,
        request: &Request,
        withdrawal: &Withdrawal,
    ) -> Result<Response, DaemonError> {
        let _ = withdrawal;
        match vault {
            Some(vault) => self.call_in_vault(vault, request),
            None => self.call(request),
        }
    }
}

/// What hangs up a call in flight.
type HangUp = Box<dyn FnOnce() + Send>;

/// A handle that withdraws one call of [`Daemon::call_withdrawable`] from another thread.
/// Clones share the call.
#[derive(Clone, Default)]
pub struct Withdrawal {
    state: Arc<Mutex<WithdrawalState>>,
}

#[derive(Default)]
struct WithdrawalState {
    withdrawn: bool,
    hang_up: Option<HangUp>,
}

impl fmt::Debug for Withdrawal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Withdrawal").field("withdrawn", &self.is_withdrawn()).finish()
    }
}

impl Withdrawal {
    fn state(&self) -> std::sync::MutexGuard<'_, WithdrawalState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Withdraws the call: hangs up now if it is connected, or as soon as it is.
    pub fn withdraw(&self) {
        let hang_up = {
            let mut state = self.state();
            state.withdrawn = true;
            state.hang_up.take()
        };
        if let Some(hang_up) = hang_up {
            hang_up();
        }
    }

    /// Whether the call was withdrawn.
    #[must_use]
    pub fn is_withdrawn(&self) -> bool {
        self.state().withdrawn
    }

    /// Says how to hang up the connected call; runs it at once if it was withdrawn already.
    pub fn on_withdraw(&self, hang_up: HangUp) {
        let mut state = self.state();
        if state.withdrawn {
            drop(state);
            hang_up();
        } else {
            state.hang_up = Some(hang_up);
        }
    }

    /// The call ended: what would hang it up goes, and with it any handle that keeps the
    /// connection open.
    pub fn forget(&self) {
        drop(self.state().hang_up.take());
    }
}

/// The events of one subscription, in the order the daemon sent them.
pub trait EventFeed: Send {
    /// Whether the daemon took this process for the window it started itself.
    fn is_window(&self) -> bool;

    /// Waits for the next event. `Ok(None)` when the daemon ended the subscription: it
    /// stopped, or it dropped a subscriber that fell behind.
    ///
    /// # Errors
    ///
    /// The connection failed, or an event could not be read.
    fn next_event(&mut self) -> Result<Option<Event>, DaemonError>;
}

/// The running agent, reached over its control endpoint.
///
/// Each call opens a connection of its own. The daemon serves connections on separate
/// threads, so a request that waits for a dialog does not hold up the status the window
/// polls meanwhile; and a daemon that restarted is simply found again on the next call.
#[derive(Debug, Clone)]
pub struct ControlDaemon {
    endpoint: Endpoint,
}

impl ControlDaemon {
    /// The agent listening on `endpoint`.
    #[must_use]
    pub const fn new(endpoint: Endpoint) -> Self {
        Self { endpoint }
    }
}

impl ControlDaemon {
    /// A connection to the agent, which waits for each answer as long as it takes. The
    /// connection itself is bounded by [`chaveiro_platform::ipc::CONNECT_WAIT`].
    fn connect_unbounded(&self) -> Result<Client<Stream>, DaemonError> {
        Stream::connect(&self.endpoint)
            .map(Client::new)
            .map_err(|error| connect_error(&self.endpoint, &error))
    }

    /// A connection to the agent that gives up on a late answer, so that a hung agent
    /// does not hold a thread of the window forever. A request that waits on the user has
    /// no bound: see [`chaveiro_proto::AnswerWait`].
    fn connect(&self) -> Result<Client<Stream>, DaemonError> {
        let stream = Stream::connect(&self.endpoint)
            .map_err(|error| connect_error(&self.endpoint, &error))?;
        let interrupter = stream.interrupter().map_err(|error| {
            DaemonError::NotSent(format!(
                "(control connection {}): expected a way to bound the wait for the agent | \
                 received: {error}",
                self.endpoint
            ))
        })?;
        let deadline =
            AnswerDeadline::new(self.endpoint.to_string(), move || interrupter.interrupt());
        Ok(Client::with_answer_deadline(stream, deadline))
    }
}

impl Daemon for ControlDaemon {
    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.connect()?.call(request).map_err(call_error)
    }

    fn call_unbounded(&self, request: &Request) -> Result<Response, DaemonError> {
        self.connect_unbounded()?.call(request).map_err(call_error)
    }

    fn call_in_vault(&self, vault: &str, request: &Request) -> Result<Response, DaemonError> {
        let mut client = self.connect()?;
        client.name_vault(Some(vault.to_owned()));
        client.call(request).map_err(call_error)
    }

    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        // Not bounded, the answer to the subscription included: events come when they
        // come. A subscription that gave up on a hung agent and tried again would take one
        // more of its pipe instances each time; this one waits on the connection it has.
        let watch = self.connect_unbounded()?.watch().map_err(call_error)?;
        Ok(Box::new(ControlEventFeed { watch }))
    }

    fn call_withdrawable(
        &self,
        vault: Option<&str>,
        request: &Request,
        withdrawal: &Withdrawal,
    ) -> Result<Response, DaemonError> {
        // Unbounded, as every request that waits on the user is: see `AnswerWait`.
        let stream = Stream::connect(&self.endpoint)
            .map_err(|error| connect_error(&self.endpoint, &error))?;
        let interrupter = stream.interrupter().map_err(|error| {
            DaemonError::NotSent(format!(
                "(control connection {}): expected a way to withdraw the request | received: {error}",
                self.endpoint
            ))
        })?;
        // The daemon sees the hang-up once both the stream and the interrupter are gone:
        // the interrupt ends the read below, which drops the stream.
        withdrawal.on_withdraw(Box::new(move || interrupter.interrupt()));
        let mut client = Client::new(stream);
        client.name_vault(vault.map(str::to_owned));
        let answer = client.call(request).map_err(call_error);
        withdrawal.forget();
        answer
    }
}

fn call_error(error: CallError) -> DaemonError {
    match error {
        CallError::Refused(refusal) => DaemonError::Refused(refusal),
        no_answer @ CallError::NoAnswer { .. } => DaemonError::NoAnswer(no_answer.to_string()),
        other => DaemonError::Failed(other.to_string()),
    }
}

/// A subscription over the control endpoint.
struct ControlEventFeed {
    watch: Watch<Stream>,
}

impl EventFeed for ControlEventFeed {
    fn is_window(&self) -> bool {
        self.watch.is_window()
    }

    fn next_event(&mut self) -> Result<Option<Event>, DaemonError> {
        self.watch.next_event().map_err(|error| {
            DaemonError::Failed(format!(
                "(control events): expected the next event | received: {error}"
            ))
        })
    }
}

/// What a failed connection means: no agent, or something else that is wrong.
fn connect_error(endpoint: &Endpoint, error: &io::Error) -> DaemonError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            DaemonError::NotRunning { endpoint: endpoint.to_string() }
        }
        // The error names the endpoint and the wait.
        // The error text is the system's, in its own language; the hint after it is ours.
        io::ErrorKind::TimedOut => DaemonError::NoAnswer(tr!(
            "{error}; if the agent hangs, `chaveiro stop --force` ends it",
            error = error
        )),
        _ => DaemonError::NotSent(format!(
            "(control endpoint {endpoint}): expected to connect | received: {error}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn missing_endpoint() -> Endpoint {
        if cfg!(windows) {
            Endpoint::NamedPipe("chaveiro-gui-test-nobody-listens-here".into())
        } else {
            Endpoint::UnixSocket(std::env::temp_dir().join("chaveiro-gui-test-nobody-listens.sock"))
        }
    }

    #[test]
    fn an_endpoint_nobody_listens_on_means_the_agent_is_not_running() {
        let daemon = ControlDaemon::new(missing_endpoint());
        match daemon.call(&Request::Status) {
            Err(DaemonError::NotRunning { endpoint }) => {
                assert_eq!(endpoint, missing_endpoint().to_string());
            }
            other => panic!("expected NotRunning | received: {other:?}"),
        }
    }

    #[test]
    fn only_a_no_in_the_agents_dialog_is_reported_without_alarm() {
        let refused = |code| DaemonError::Refused(ControlError::new(code, "refused"));
        for (error, expected) in [
            (refused(ErrorCode::NotApproved), Tone::Neutral),
            (refused(ErrorCode::Malformed), Tone::Danger),
            (DaemonError::Failed("connection reset".into()), Tone::Danger),
        ] {
            assert_eq!(error.tone(), expected, "({error:?})");
        }
    }

    #[test]
    fn a_watch_without_an_agent_says_it_is_not_running() {
        let daemon = ControlDaemon::new(missing_endpoint());
        match daemon.watch() {
            Err(DaemonError::NotRunning { endpoint }) => {
                assert_eq!(endpoint, missing_endpoint().to_string());
            }
            Err(other) => panic!("(watch): expected NotRunning | received: {other:?}"),
            Ok(_) => panic!("(watch): expected NotRunning | received: a subscription"),
        }
    }

    #[test]
    fn connection_errors_other_than_absence_are_failures_naming_the_endpoint() {
        let endpoint = missing_endpoint();
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "access denied");
        let error = connect_error(&endpoint, &denied);
        assert_eq!(
            error.to_string(),
            format!("(control endpoint {endpoint}): expected to connect | received: access denied")
        );
        // No connection, so no request went out: a move can have written nothing.
        assert!(
            matches!(error, DaemonError::NotSent(_)),
            "(connection denied): expected NotSent | received: {error:?}"
        );
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "refused");
        assert!(matches!(connect_error(&endpoint, &refused), DaemonError::NotRunning { .. }));
        let busy = io::Error::new(io::ErrorKind::TimedOut, "every pipe instance busy");
        assert_eq!(
            connect_error(&endpoint, &busy),
            DaemonError::NoAnswer(
                "every pipe instance busy; if the agent hangs, `chaveiro stop --force` ends it"
                    .to_owned()
            ),
            "(connect timed out): expected the agent taken for one that does not answer"
        );
    }

    #[test]
    fn the_hint_after_a_connect_timeout_speaks_portuguese() {
        let busy = io::Error::new(io::ErrorKind::TimedOut, "every pipe instance busy");
        let error =
            chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, || {
                connect_error(&missing_endpoint(), &busy)
            });
        assert_eq!(
            error,
            DaemonError::NoAnswer(
                "every pipe instance busy; se o agente travar, `chaveiro stop --force` o encerra"
                    .to_owned()
            ),
            "(connect timed out, pt-BR): expected the system's text, then our hint in Portuguese"
        );
    }

    #[test]
    fn a_late_answer_is_no_answer_and_other_call_errors_are_failures() {
        let late = CallError::NoAnswer {
            daemon: r"\\.\pipe\chaveiro-control".to_owned(),
            waited: std::time::Duration::from_secs(10),
        };
        let message = late.to_string();
        assert_eq!(call_error(late), DaemonError::NoAnswer(message));
        assert!(
            matches!(call_error(CallError::Closed), DaemonError::Failed(_)),
            "(closed connection): expected a failure"
        );
        let refusal = ControlError::new(ErrorCode::NotApproved, "denied");
        assert_eq!(call_error(CallError::Refused(refusal.clone())), DaemonError::Refused(refusal));
    }

    /// An endpoint of this test process, named after `label`.
    fn test_endpoint(label: &str) -> Endpoint {
        let name = format!("chaveiro-gui-test-{label}-{}", std::process::id());
        if cfg!(windows) {
            Endpoint::NamedPipe(name)
        } else {
            Endpoint::UnixSocket(
                chaveiro_platform::paths::Paths::sandbox_base_directory()
                    .join(name)
                    .join("control.sock"),
            )
        }
    }

    /// A daemon on `endpoint` that answers one `request` with `answer`, and returns the
    /// vault the request named.
    fn answer_once(
        endpoint: &Endpoint,
        request: Request,
        answer: Response,
    ) -> std::thread::JoinHandle<Option<String>> {
        let listener = chaveiro_platform::ipc::Listener::bind(endpoint).unwrap();
        std::thread::spawn(move || {
            let mut connection = io::BufReader::new(listener.accept().unwrap());
            let received = chaveiro_proto::read_request(&mut connection).unwrap().unwrap();
            let received = received.unwrap();
            assert_eq!(received.request, request);
            chaveiro_proto::write_response(connection.get_mut(), &answer).unwrap();
            received.vault
        })
    }

    #[test]
    fn a_call_in_a_vault_names_it_and_a_plain_call_names_none() {
        let endpoint = test_endpoint("named-vault");
        let answering_daemon = answer_once(&endpoint, Request::VaultLock, Response::Stopping);
        let answer =
            ControlDaemon::new(endpoint.clone()).call_in_vault("work", &Request::VaultLock);
        assert_eq!(answer, Ok(Response::Stopping));
        assert_eq!(
            answering_daemon.join().unwrap().as_deref(),
            Some("work"),
            "(call in vault work): expected the request to name work"
        );
        remove_test_endpoint(&endpoint);

        let endpoint = test_endpoint("unnamed-vault");
        let answering_daemon = answer_once(&endpoint, Request::VaultLock, Response::Stopping);
        let answer = ControlDaemon::new(endpoint.clone()).call(&Request::VaultLock);
        assert_eq!(answer, Ok(Response::Stopping));
        assert_eq!(
            answering_daemon.join().unwrap(),
            None,
            "(plain call): expected no vault, so a single vault reads it as before"
        );
        remove_test_endpoint(&endpoint);
    }

    /// A daemon that knows only the plain call: the default refuses a named vault.
    struct SingleVaultDaemon;

    impl Daemon for SingleVaultDaemon {
        fn call(&self, _request: &Request) -> Result<Response, DaemonError> {
            Ok(Response::Stopping)
        }

        fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
            Err(DaemonError::Failed("no events".to_owned()))
        }
    }

    #[test]
    fn a_daemon_that_cannot_name_a_vault_refuses_a_call_in_one() {
        let error = SingleVaultDaemon.call_in_vault("work", &Request::VaultLock).unwrap_err();
        assert_eq!(
            error.to_string(),
            "(vault \"work\"): expected a daemon that serves several vaults | received: one that \
             serves one; nothing was sent"
        );
        let withdrawal = Withdrawal::default();
        assert_eq!(
            SingleVaultDaemon.call_withdrawable(None, &Request::VaultLock, &withdrawal),
            Ok(Response::Stopping),
            "(withdrawable call without a vault): expected the plain call"
        );
    }

    fn remove_test_endpoint(endpoint: &Endpoint) {
        if let Endpoint::UnixSocket(path) = endpoint {
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
        }
    }

    #[test]
    fn a_call_goes_through_a_bounded_connection_and_returns_the_answer() {
        let endpoint = test_endpoint("bounded");
        let answering_daemon = answer_once(&endpoint, Request::Stop, Response::Stopping);

        let answer = ControlDaemon::new(endpoint.clone()).call(&Request::Stop);

        answering_daemon.join().unwrap();
        assert_eq!(answer, Ok(Response::Stopping));
        remove_test_endpoint(&endpoint);
    }

    #[test]
    fn an_unbounded_call_returns_the_answer() {
        let endpoint = test_endpoint("unbounded");
        let answering_daemon = answer_once(&endpoint, Request::Stop, Response::Stopping);

        let answer = ControlDaemon::new(endpoint.clone()).call_unbounded(&Request::Stop);

        answering_daemon.join().unwrap();
        assert_eq!(answer, Ok(Response::Stopping));
        remove_test_endpoint(&endpoint);
    }

    #[test]
    fn a_withdrawn_call_hangs_up_and_the_daemon_sees_it() {
        use std::io::Read;

        let endpoint = test_endpoint("withdrawn");
        let listener = chaveiro_platform::ipc::Listener::bind(&endpoint).unwrap();
        let (request_read, request_was_read) = std::sync::mpsc::channel();
        // A daemon whose dialog never closes: it reads the request, says so, then waits for
        // the client to go, and reports whether it went.
        let dialog_daemon = std::thread::spawn(move || {
            let mut connection = io::BufReader::new(listener.accept().unwrap());
            let request = chaveiro_proto::read_request(&mut connection);
            let _ = request_read.send((matches!(request, Ok(Some(Ok(_)))), format!("{request:?}")));
            // Returns at end of stream or on a reset: either is the client gone.
            let mut rest = Vec::new();
            let _ = connection.read_to_end(&mut rest);
            rest.is_empty()
        });
        let withdrawal = Withdrawal::default();
        let caller = {
            let withdrawal = withdrawal.clone();
            let endpoint = endpoint.clone();
            std::thread::spawn(move || {
                ControlDaemon::new(endpoint).call_withdrawable(
                    None,
                    &Request::VaultTrash { item: "x".into() },
                    &withdrawal,
                )
            })
        };
        // Withdrawn once the daemon holds the request, as the user withdraws a question
        // whose dialog is up. A fixed pause let a loaded machine hang up before the write.
        let patience = std::time::Duration::from_secs(10);
        match request_was_read.recv_timeout(patience) {
            Ok((true, _)) => {}
            Ok((false, read)) => {
                panic!("(daemon): expected to read the trash request | received: {read}")
            }
            Err(error) => panic!(
                "(daemon): expected the request read within {patience:?} | received: {error}"
            ),
        }
        withdrawal.withdraw();

        let answer = caller.join().unwrap();
        assert!(answer.is_err(), "(withdrawn call): expected no answer | received: {answer:?}");
        assert!(dialog_daemon.join().unwrap(), "(daemon): expected the client to hang up");
        assert!(withdrawal.is_withdrawn());
        remove_test_endpoint(&endpoint);
    }

    #[test]
    fn a_withdrawal_before_the_connection_hangs_up_as_soon_as_it_connects() {
        let withdrawal = Withdrawal::default();
        withdrawal.withdraw();
        let hung_up = Arc::new(Mutex::new(false));
        let flag = Arc::clone(&hung_up);
        withdrawal.on_withdraw(Box::new(move || *flag.lock().unwrap() = true));
        assert!(*hung_up.lock().unwrap(), "(late connection): expected an immediate hang-up");

        let later = Withdrawal::default();
        let flag = Arc::new(Mutex::new(false));
        let seen = Arc::clone(&flag);
        later.on_withdraw(Box::new(move || *seen.lock().unwrap() = true));
        later.forget();
        later.withdraw();
        assert!(!*flag.lock().unwrap(), "(ended call): expected nothing left to hang up");
    }

    #[test]
    fn errors_read_as_the_daemon_wrote_them() {
        let refusal = DaemonError::Refused(ControlError::new(ErrorCode::NotApproved, "denied"));
        assert_eq!(refusal.to_string(), "denied");
        assert_eq!(DaemonError::Failed("broken".into()).to_string(), "broken");
        assert_eq!(DaemonError::NoAnswer("late".into()).to_string(), "late");
        let absent = DaemonError::NotRunning { endpoint: "/run/x.sock".into() };
        assert_eq!(
            absent.to_string(),
            "(control endpoint /run/x.sock): expected the agent | received: nothing listens"
        );
    }
}
