// SPDX-License-Identifier: GPL-3.0-or-later

//! The second name of the agent pipe on Windows, the one OpenSSH's agent has
//! (`[agent] openssh_pipe`), for programs that look for no other. The configuration decides
//! at every load whether it is served. A program that holds the name is a problem of the
//! status, not a reason to stop: the agent keeps serving its own pipe.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_platform::ipc::{Interrupter, Listener, PipeHolder, Stream, pipe_holder};
use chaveiro_platform::paths::Endpoint;
use chaveiro_proto::ProblemKind;
use chaveiro_ssh::agent::Agent;
use chaveiro_ssh::origin::Transport;

use crate::acceptor::accept_each;
use crate::daemon::ServedListener;
use crate::diagnostics;
use crate::keys::KeyProblem;
use crate::server::{MAX_CONNECTIONS, serve_connection};
use crate::wsl_listeners::WslListeners;

/// The setting, which is what the problem is about.
const SETTING: &str = "agent.openssh_pipe";

/// How long opening the pipe waits for this agent to let go of it: a pipe turned off is
/// taken until the last of its connections has ended.
const RELEASE_WAIT: Duration = Duration::from_secs(1);

/// The open connections of the pipe. A client that stayed connected after the pipe was
/// turned off would go on being served, and keep the name taken.
#[derive(Default)]
struct Connections(Mutex<OpenConnections>);

#[derive(Default)]
struct OpenConnections {
    ended: bool,
    last: u64,
    interrupters: BTreeMap<u64, Interrupter>,
}

impl Connections {
    fn lock(&self) -> MutexGuard<'_, OpenConnections> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `serve` on `stream` as one of these. Not at all once they were ended, nor when
    /// the system gives no way to end it.
    fn serve(&self, stream: Stream, serve: impl FnOnce(Stream, &dyn Fn() -> bool)) {
        let number = {
            let mut open = self.lock();
            let Ok(interrupter) = stream.interrupter() else { return };
            if open.ended {
                return;
            }
            open.last += 1;
            let number = open.last;
            open.interrupters.insert(number, interrupter);
            number
        };
        serve(stream, &|| self.lock().ended);
        self.lock().interrupters.remove(&number);
    }

    /// Ends every connection, and the ones not served yet.
    fn end(&self) {
        let interrupters = {
            let mut open = self.lock();
            open.ended = true;
            std::mem::take(&mut open.interrupters)
        };
        for interrupter in interrupters.values() {
            interrupter.interrupt();
        }
    }
}

/// The listener on the OpenSSH agent's pipe, as the configuration last had it.
pub(crate) struct OpensshPipe {
    /// `None` on a system without named pipes, where the setting does nothing.
    endpoint: Option<Endpoint>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    served: Option<(ServedListener, Arc<Connections>)>,
    /// Why the pipe the configuration asks for is not served.
    problem: Option<String>,
    /// The daemon is stopping: nothing is opened any more.
    stopped: bool,
}

impl OpensshPipe {
    pub(crate) fn new(endpoint: Option<Endpoint>) -> Self {
        Self { endpoint, state: Mutex::default() }
    }

    /// Opens or closes the pipe as `wanted` says. A pipe that could not be opened before
    /// is tried again.
    pub(crate) fn follow(
        &self,
        wanted: bool,
        agent: &Arc<Agent>,
        wsl_listeners: &Arc<WslListeners>,
    ) {
        let Some(endpoint) = &self.endpoint else { return };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !wanted || state.stopped {
            if let Some((served, connections)) = state.served.take() {
                served.listener.close();
                connections.end();
                diagnostics::info(format_args!("no longer serving on {endpoint}"));
            }
            state.problem = None;
            return;
        }
        if state.served.as_ref().is_some_and(|(served, _)| !served.thread.is_finished()) {
            return;
        }
        state.served = None;
        match open_when_released(endpoint, agent, wsl_listeners) {
            Ok(served) => {
                diagnostics::info(format_args!("also serving on {endpoint}"));
                state.served = Some(served);
                state.problem = None;
            }
            Err(error) => {
                let holder =
                    (error.kind() == io::ErrorKind::AddrInUse).then(|| pipe_holder(endpoint));
                let problem = not_served(endpoint, holder, &error);
                diagnostics::warning(format_args!("{problem}"));
                state.problem = Some(problem);
            }
        }
    }

    /// The problem of a pipe the configuration asks for and nobody serves.
    pub(crate) fn problem(&self) -> Option<KeyProblem> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.problem.clone().map(|message| KeyProblem {
            kind: ProblemKind::Agent,
            name: SETTING.to_owned(),
            message,
            explanation: None,
        })
    }

    /// Hands over the listener for the daemon to close as it stops, and opens no other.
    pub(crate) fn stop(&self) -> Option<ServedListener> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stopped = true;
        state.served.take().map(|(served, _)| served)
    }
}

/// [`open`], waiting up to [`RELEASE_WAIT`] while it is this agent that still holds the
/// name. Every instance taken, by a connection that is ending, tells no holder.
fn open_when_released(
    endpoint: &Endpoint,
    agent: &Arc<Agent>,
    wsl_listeners: &Arc<WslListeners>,
) -> io::Result<(ServedListener, Arc<Connections>)> {
    let deadline = Instant::now() + RELEASE_WAIT;
    loop {
        match open(endpoint, agent, wsl_listeners) {
            Err(error)
                if error.kind() == io::ErrorKind::AddrInUse
                    && Instant::now() < deadline
                    && pipe_holder(endpoint).is_none_or(|holder| is_this_process(&holder)) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            opened => return opened,
        }
    }
}

fn is_this_process(holder: &PipeHolder) -> bool {
    holder.process_id == std::process::id()
}

/// Listens on `endpoint` and serves it as the agent's own pipe is: same access list, same
/// detection of where a request comes from, same policy and audit log.
fn open(
    endpoint: &Endpoint,
    agent: &Arc<Agent>,
    wsl_listeners: &Arc<WslListeners>,
) -> io::Result<(ServedListener, Arc<Connections>)> {
    let listener = Arc::new(Listener::bind(endpoint)?);
    let connections = Arc::new(Connections::default());
    let (served, open, agent, wsl_listeners) = (
        Arc::clone(&listener),
        Arc::clone(&connections),
        Arc::clone(agent),
        Arc::clone(wsl_listeners),
    );
    let thread = thread::Builder::new().name("openssh-listener".to_owned()).spawn(move || {
        let error = accept_each(&served, "openssh-connection", MAX_CONNECTIONS, move |stream| {
            open.serve(stream, |stream, ended| {
                serve_connection(stream, Transport::Local, &agent, &wsl_listeners, ended);
            });
        });
        // Closing the listener ends it with a broken pipe, which is no news.
        if error.kind() != io::ErrorKind::BrokenPipe {
            diagnostics::warning(format_args!(
                "(openssh-listener): expected to keep accepting connections | received: {error}; \
                 `chaveiro reload` opens the pipe again"
            ));
        }
    })?;
    Ok((ServedListener { name: "openssh-listener", listener, thread }, connections))
}

/// Why `endpoint` is not served: who holds it, when the name is in use (`holder` is then
/// `Some`), or the error of opening it.
fn not_served(
    endpoint: &Endpoint,
    holder: Option<Option<PipeHolder>>,
    error: &io::Error,
) -> String {
    let Some(holder) = holder else {
        return format!("(endpoint {endpoint}): expected to listen | received: {error}");
    };
    if holder.as_ref().is_some_and(is_this_process) {
        return format!(
            "(endpoint {endpoint}): expected it to be free | received: held by this agent (PID \
             {}), which has not closed it yet; run `chaveiro reload` again",
            std::process::id()
        );
    }
    let holder = holder.map_or_else(|| "another program".to_owned(), |holder| holder.to_string());
    format!(
        "(endpoint {endpoint}): expected it to be free | received: held by {holder}; the agent \
         serves on its own pipe. Stop that program's agent, then run `chaveiro reload`"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> Endpoint {
        Endpoint::NamedPipe("held-openssh-ssh-agent".to_owned())
    }

    #[test]
    fn a_pipe_that_is_not_served_says_who_holds_it_or_what_went_wrong() {
        let error = io::Error::other("out of handles");
        let holder = PipeHolder { process_id: 9, program: Some("ssh-agent.exe".to_owned()) };
        let this_agent = PipeHolder { process_id: std::process::id(), program: None };
        let held = |who: &str| {
            format!(
                "(endpoint {}): expected it to be free | received: held by {who}; the agent \
                 serves on its own pipe. Stop that program's agent, then run `chaveiro reload`",
                endpoint()
            )
        };
        assert_eq!(
            not_served(&endpoint(), Some(Some(holder)), &error),
            held("ssh-agent.exe (PID 9)")
        );
        assert_eq!(not_served(&endpoint(), Some(None), &error), held("another program"));
        assert_eq!(
            not_served(&endpoint(), Some(Some(this_agent)), &error),
            format!(
                "(endpoint {}): expected it to be free | received: held by this agent (PID {}), \
                 which has not closed it yet; run `chaveiro reload` again",
                endpoint(),
                std::process::id()
            )
        );
        assert_eq!(
            not_served(&endpoint(), None, &error),
            format!("(endpoint {}): expected to listen | received: out of handles", endpoint())
        );
    }

    #[test]
    fn nothing_is_asked_of_a_system_without_the_pipe() {
        let pipe = OpensshPipe::new(None);
        assert!(pipe.problem().is_none(), "(no endpoint): expected no problem");
        assert!(pipe.stop().is_none(), "(no endpoint): expected no listener");
    }
}
