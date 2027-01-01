// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's own window: `chaveiro-gui`, started by the daemon for `open-window`.
//!
//! The daemon remembers the process it started by what the kernel says about it, its id
//! and its start time, and never by its path or by anything a client says. A control
//! connection whose peer is that process is the window; see `docs/security.md` for what
//! that lets it do and why.
//!
//! The child is kept and not reaped until it ends: until then its process id cannot go to
//! another process, on Linux because it stays a zombie at worst, on Windows because the
//! handle stays open.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_i18n::{LANGUAGE_VARIABLE, LanguageCell};
use chaveiro_peercred::ProcessInfo;
use chaveiro_platform::process::{ChildProcess, ChildRequest};
use chaveiro_platform::{capture, display};
use chaveiro_proto::{ControlError, ErrorCode, Event};
use chaveiro_ssh::agent::Requester;

use crate::diagnostics;
use crate::events::EventHub;
use crate::helpers::HelperGuard;

/// How the daemon starts its window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WindowStart {
    /// With a tray icon, which closing the window hides it in: `tray` under `[window]`.
    pub tray: bool,
    /// Hidden in the tray, for `start_in_tray` when the daemon starts.
    pub hidden: bool,
}

impl WindowStart {
    /// The command line of `chaveiro-gui` that asks for this start.
    #[must_use]
    pub fn arguments(self) -> Vec<&'static str> {
        match (self.tray, self.hidden) {
            (false, _) => Vec::new(),
            (true, false) => vec!["--tray"],
            (true, true) => vec!["--tray", "--hidden"],
        }
    }
}

/// Starts the window program.
pub trait WindowLauncher: Send + Sync {
    /// Starts a window, as `start` says.
    ///
    /// # Errors
    ///
    /// A [`ControlError`] that says why no window could start, for the client.
    fn launch(&self, start: WindowStart) -> Result<Box<dyn LaunchedWindow>, ControlError>;
}

/// A window the daemon started.
pub trait LaunchedWindow: Send {
    /// The process, as the kernel names it.
    fn identity(&self) -> ProcessIdentity;

    /// Whether it ended. A window that ended is reaped here.
    fn has_ended(&mut self) -> bool;

    /// Ends it and reaps it: a window started in place of another that never came up.
    fn end(&mut self);
}

/// Starts `chaveiro-gui` from beside the daemon's executable, on the user's display.
pub struct ProgramWindowLauncher {
    program: PathBuf,
    /// What the daemon recorded about the program at its start. Without it the program is
    /// started as it is found.
    guard: Option<Arc<HelperGuard>>,
    /// The language each window is told to speak; see [`ProgramWindowLauncher::speaking`].
    language: Arc<LanguageCell>,
    /// Whether captures may show each window; see [`ProgramWindowLauncher::capturing`].
    screen_capture: Arc<AtomicBool>,
}

impl ProgramWindowLauncher {
    /// Starts `program`.
    #[must_use]
    pub fn new(program: PathBuf) -> Self {
        Self {
            program,
            guard: None,
            language: Arc::new(LanguageCell::default()),
            screen_capture: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Tells each window whether screenshots and screen sharing may capture it, from
    /// `allowed`, read when the window starts, as `ProcessApprover::capturing` does for the
    /// dialog.
    #[must_use]
    pub fn capturing(mut self, allowed: Arc<AtomicBool>) -> Self {
        self.screen_capture = allowed;
        self
    }

    /// Refuses to start the program when it is not what `guard` recorded, and starts the
    /// file the check looked at.
    #[must_use]
    pub fn guarded(mut self, guard: Arc<HelperGuard>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// The window program.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Tells each window to speak the language in `language`, read when the window starts,
    /// for the reasons given at `ProcessApprover::speaking`.
    #[must_use]
    pub fn speaking(mut self, language: Arc<LanguageCell>) -> Self {
        self.language = language;
        self
    }

    /// `chaveiro-gui` beside the running executable.
    #[must_use]
    pub fn beside_this_executable() -> Self {
        Self::new(crate::helpers::helper_beside_this_executable("chaveiro-gui"))
    }

    fn failed(&self, received: impl std::fmt::Display) -> ControlError {
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(window {}): expected the window program to start | received: {received}",
                self.program.display()
            ),
        )
    }
}

impl WindowLauncher for ProgramWindowLauncher {
    fn launch(&self, start: WindowStart) -> Result<Box<dyn LaunchedWindow>, ControlError> {
        // A program held from the start runs from that file whatever its path is now.
        let held = self.guard.as_ref().is_some_and(|guard| guard.holds_descriptor());
        if !held && !self.program.is_file() {
            return Err(self.failed("no such file"));
        }
        // Checked before anything else, so a program that changed is refused, and audited,
        // whether or not a session is there. The file the check looked at is the one
        // started, where the system allows it.
        let checked = match &self.guard {
            Some(guard) => guard.open_for_launch().map_err(|error| self.failed(error))?,
            None => None,
        };
        let environment = display::display_environment();
        if !environment.is_present() {
            return Err(ControlError::new(
                ErrorCode::Failed,
                "(window): expected a graphical session to open in | received: none",
            ));
        }
        // Null streams, and no console window on Windows. A daemon that started before the
        // graphical session tells the window where it is. Of the daemon's environment the
        // window keeps the display, the session and the locale, and nothing else that could
        // load code into it.
        let mut request = ChildRequest::new(&self.program)
            .args(start.arguments())
            .bundled_helper_environment()
            .envs(environment.variables().iter().map(|(name, value)| (name, value)))
            .envs([
                (LANGUAGE_VARIABLE, self.language.get().tag()),
                (
                    capture::SCREEN_CAPTURE_VARIABLE,
                    capture::variable_value(self.screen_capture.load(Ordering::Relaxed)),
                ),
            ]);
        if let Some(checked) = checked {
            request = request.executing_file(checked);
        }
        // Born with the daemon's restricted access lists on its process and first thread,
        // so no program of the user's can open the window before it hardens itself: the
        // agent answers the window's reads of vault fields without a dialog.
        let mut child = chaveiro_platform::process::spawn_restricted(request)
            .map_err(|error| self.failed(error))?;
        let pid = child.id();
        // The same reading the peer of a connection gets, so the two compare.
        match ProcessInfo::of(pid).map(|process| process.start_time) {
            Ok(Some(start_time)) => Ok(Box::new(ChildWindow {
                child,
                identity: ProcessIdentity { pid, start_time: Some(start_time) },
            })),
            // Without a start time the process id alone would name the window, and a
            // process id can change hands: no window rather than a guess.
            other => {
                let _ = child.kill();
                let _ = child.wait();
                let received = match other {
                    Ok(_) => "a process without a start time".to_owned(),
                    Err(error) => error.to_string(),
                };
                Err(self.failed(received))
            }
        }
    }
}

/// A window started as a child process.
struct ChildWindow {
    child: ChildProcess,
    identity: ProcessIdentity,
}

impl LaunchedWindow for ChildWindow {
    fn identity(&self) -> ProcessIdentity {
        self.identity
    }

    fn has_ended(&mut self) -> bool {
        // A child that cannot be waited for is no window to trust.
        !matches!(self.child.try_wait(), Ok(None))
    }

    fn end(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The refusal of `replace-window` to a client that is not the window.
pub(crate) fn replacement_refused() -> ControlError {
    ControlError::new(
        ErrorCode::NotAllowed,
        "(replace-window): expected a request from the agent's window | received: one from \
         another process",
    )
}

/// How long `replace-window` waits for the new window to subscribe before it ends it and
/// keeps the old one. Well inside the window's own wait for the answer, the 10 s of
/// `QUICK_ANSWER_WAIT`, so the old window hears which way it went.
const REPLACEMENT_WAIT: Duration = Duration::from_secs(5);

/// How often the wait for a new window checks that the window still runs.
const REPLACEMENT_CHECK: Duration = Duration::from_millis(100);

/// The one window the daemon may have open.
pub(crate) struct WindowSlot {
    launcher: Box<dyn WindowLauncher>,
    /// See [`REPLACEMENT_WAIT`]; shorter in tests.
    replacement_wait: Duration,
    current: Mutex<Option<Box<dyn LaunchedWindow>>>,
    /// Windows replaced by a new one that may not have ended yet: kept, like the current
    /// one, until they are reaped, so their process ids cannot pass to another process.
    replaced: Mutex<Vec<Box<dyn LaunchedWindow>>>,
    /// Looks at what is attached to the window, when the window is the program it records.
    watch: Option<Arc<HelperGuard>>,
    /// The window whose attachment was written to the audit log last, so a window that is
    /// attached to is reported once and not at every request it makes.
    reported: Mutex<Option<ProcessIdentity>>,
}

impl WindowSlot {
    pub(crate) fn new(launcher: Box<dyn WindowLauncher>) -> Self {
        Self {
            launcher,
            replacement_wait: REPLACEMENT_WAIT,
            current: Mutex::new(None),
            replaced: Mutex::new(Vec::new()),
            watch: None,
            reported: Mutex::new(None),
        }
    }

    /// Takes a window that has another program attached to it for no window: see
    /// [`HelperGuard::trace_refusal`]. The window hardens itself on start, so what is
    /// attached to it when it makes a request was attached before.
    pub(crate) fn watched_by(mut self, guard: Arc<HelperGuard>) -> Self {
        self.watch = Some(guard);
        self
    }

    /// Waits `wait` for a new window to come up rather than [`REPLACEMENT_WAIT`].
    #[cfg(test)]
    pub(crate) fn waiting_for_replacements(mut self, wait: Duration) -> Self {
        self.replacement_wait = wait;
        self
    }

    /// The window, if one is open. One that ended is forgotten here.
    fn open_window(&self) -> MutexGuard<'_, Option<Box<dyn LaunchedWindow>>> {
        let mut current = self.current.lock().unwrap_or_else(PoisonError::into_inner);
        if current.as_mut().is_some_and(|window| window.has_ended()) {
            *current = None;
        }
        self.replaced
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain_mut(|window| !window.has_ended());
        current
    }

    /// Opens the window, with a tray icon if `tray`, or asks the open one to come to the
    /// front through `events`, out of the tray if it hides there. Returns whether it was
    /// open already.
    pub(crate) fn open(&self, events: &EventHub, tray: bool) -> Result<bool, ControlError> {
        let mut current = self.open_window();
        if let Some(window) = current.as_ref() {
            events.publish_to_window(&Event::Raise, window.identity());
            return Ok(true);
        }
        let window = self.launcher.launch(WindowStart { tray, hidden: false })?;
        diagnostics::info(format_args!("window started as process {}", window.identity().pid));
        *current = Some(window);
        Ok(false)
    }

    /// Starts the window hidden in the tray, unless one is open. For `start_in_tray`, as
    /// the daemon starts.
    pub(crate) fn start_in_tray(&self) -> Result<(), ControlError> {
        let mut current = self.open_window();
        if current.is_none() {
            let window = self.launcher.launch(WindowStart { tray: true, hidden: true })?;
            diagnostics::info(format_args!(
                "window started in the tray as process {}",
                window.identity().pid
            ));
            *current = Some(window);
        }
        Ok(())
    }

    /// Starts a new window hidden in the tray in place of `requester`, which must be the
    /// window: from the answer on, the new process is the window and `requester` is a
    /// client like any other, which ends by itself. The window asks for this when it hides
    /// in the tray after it held a secret, so that no copy its toolkit freed without
    /// wiping outlives the hide. The old window is kept until it is reaped.
    ///
    /// The new window takes over at once, so a `chaveiro gui` meanwhile raises it as it
    /// subscribes (see [`EventHub::publish_to_window`]), but the answer waits for that
    /// subscription, which a hidden window makes once its tray icon shows. A new window
    /// that ends first or does not subscribe in time is ended, and the old one is the
    /// window again: an error answers, and the old process stays. A new window still
    /// starting when the old one has ended stays the window instead.
    pub(crate) fn replace(
        &self,
        requester: &Requester,
        events: &EventHub,
    ) -> Result<(), ControlError> {
        let (old, new_identity) = {
            let mut current = self.open_window();
            let peer = requester.lineage.as_ref().map(|lineage| lineage.process);
            let is_current = current.as_ref().is_some_and(|window| {
                window.identity().start_time.is_some() && Some(window.identity()) == peer
            });
            if !is_current {
                return Err(replacement_refused());
            }
            let window = self.launcher.launch(WindowStart { tray: true, hidden: true })?;
            let new_identity = window.identity();
            // `is_current` held, so there was a window to take.
            let Some(old) = current.replace(window) else { return Err(replacement_refused()) };
            (old, new_identity)
        };
        // Not under the lock: the new window's `watch` asks `is_window` first.
        if self.new_window_came_up(new_identity, events) {
            let old_identity = old.identity();
            diagnostics::info(format_args!(
                "window process {} replaced by process {}, hidden in the tray",
                old_identity.pid, new_identity.pid
            ));
            self.replaced.lock().unwrap_or_else(PoisonError::into_inner).push(old);
            // A raise queued on the old window's subscription before the new one took over
            // still reaches it, and the old process passes it on as it ends (see the
            // window's `EndReplaced`). One held because the old window had no subscription
            // then would be lost with it: the new window takes it.
            if let Some(event) = events.drop_window(old_identity) {
                events.publish_to_window(&event, new_identity);
            }
            return Ok(());
        }
        Err(self.take_back(old, new_identity, events))
    }

    /// Waits for the window `new` to subscribe, while it runs and for
    /// [`WindowSlot::replacement_wait`] at most.
    fn new_window_came_up(&self, new: ProcessIdentity, events: &EventHub) -> bool {
        let deadline = Instant::now() + self.replacement_wait;
        loop {
            if events.wait_for_window(new, REPLACEMENT_CHECK) {
                return true;
            }
            let still_current =
                self.open_window().as_ref().is_some_and(|window| window.identity() == new);
            if !still_current || Instant::now() >= deadline {
                return false;
            }
        }
    }

    /// Makes `old` the window again after the window `new` started in its place did not
    /// come up, and ends `new`; but when `old` has ended and `new` still runs, `new` stays
    /// the window. The refusal says so.
    fn take_back(
        &self,
        mut old: Box<dyn LaunchedWindow>,
        new: ProcessIdentity,
        events: &EventHub,
    ) -> ControlError {
        let mut current = self.open_window();
        let new_runs = current.as_ref().is_some_and(|window| window.identity() == new);
        let received = if new_runs { "no subscription in time" } else { "it ended" };
        if new_runs && old.has_ended() {
            // The old window heard it was no longer the window and ended meanwhile: ending
            // the new one too would leave none. It stays, late, and keeps what was sent
            // for it.
            diagnostics::warning(format_args!(
                "(window replacement): expected process {} to come up in the tray | received: \
                 {received}; process {} ended, so it stays the window",
                new.pid,
                old.identity().pid
            ));
            return ControlError::new(
                ErrorCode::Failed,
                format!(
                    "(replace-window): expected the new window to come up in the tray | \
                     received: {received}"
                ),
            );
        }
        diagnostics::warning(format_args!(
            "(window replacement): expected process {} to come up in the tray | received: \
             {received}; process {} stays the window",
            new.pid,
            old.identity().pid
        ));
        if new_runs && let Some(mut unwanted) = current.take() {
            unwanted.end();
        }
        let pending = events.drop_window(new);
        if current.is_none() && !old.has_ended() {
            let old_identity = old.identity();
            *current = Some(old);
            // A `chaveiro gui` meanwhile was meant for whichever window is up.
            if let Some(event) = pending {
                events.publish_to_window(&event, old_identity);
            }
        } else {
            // Another window opened meanwhile, or the old one ended: it is not taken back.
            // Its subscription closes, or it would go on taking itself for the window.
            let _ = events.drop_window(old.identity());
            if let (Some(event), Some(window)) = (pending, current.as_ref()) {
                events.publish_to_window(&event, window.identity());
            }
            self.replaced.lock().unwrap_or_else(PoisonError::into_inner).push(old);
        }
        ControlError::new(
            ErrorCode::Failed,
            format!(
                "(replace-window): expected the new window to come up in the tray | received: \
                 {received}"
            ),
        )
    }

    /// Whether `requester` is the window: the very process the daemon started, by id and
    /// start time, and still running.
    pub(crate) fn is_window(&self, requester: &Requester) -> bool {
        let Some(peer) = requester.lineage.as_ref().map(|lineage| lineage.process) else {
            return false;
        };
        let is_the_process = self.open_window().as_ref().is_some_and(|window| {
            let identity = window.identity();
            identity.start_time.is_some() && identity == peer
        });
        is_the_process && self.is_not_attached_to(peer)
    }

    /// Whether nothing is attached to the window `window`: what lets it read vault fields
    /// without a dialog. The refusal is audited once for each window.
    fn is_not_attached_to(&self, window: ProcessIdentity) -> bool {
        let Some(guard) = &self.watch else { return true };
        let Some(refusal) = guard.trace_refusal(window.pid) else {
            return true;
        };
        let mut reported = self.reported.lock().unwrap_or_else(PoisonError::into_inner);
        if *reported != Some(window) {
            guard.audit_trace_refusal(&refusal);
            *reported = Some(window);
        }
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread;

    use chaveiro_core::burst::{Lineage, ProcessSystem, TerminalSession};

    use super::*;

    /// A window launcher that starts nothing. Its windows are processes that already run,
    /// this test process by default, and end when the test says so.
    #[derive(Clone)]
    pub(crate) struct FakeWindowLauncher {
        identity: ProcessIdentity,
        /// The identities the next launches take, in order, before `identity`.
        next_identities: Arc<Mutex<Vec<ProcessIdentity>>>,
        /// Whether each window launched so far has ended, in launch order.
        ended: Arc<Mutex<Vec<Arc<AtomicBool>>>>,
        launches: Arc<AtomicUsize>,
        starts: Arc<Mutex<Vec<WindowStart>>>,
        /// Where each window subscribes as it starts, as a real one does once it is up;
        /// `None` for windows that never subscribe.
        comes_up_on: Arc<Mutex<Option<Arc<EventHub>>>>,
        /// The subscriptions those windows hold, which end with the launcher.
        subscriptions: Arc<Mutex<Vec<crate::events::Subscription>>>,
        /// The next window ends as it starts, as one that finds no tray host does.
        next_dies: Arc<AtomicBool>,
    }

    impl FakeWindowLauncher {
        /// Each window it starts from now on subscribes to `hub` as it starts.
        pub(crate) fn windows_come_up_on(&self, hub: Arc<EventHub>) {
            *self.comes_up_on.lock().unwrap_or_else(PoisonError::into_inner) = Some(hub);
        }

        /// The next window it starts ends at once, without subscribing.
        pub(crate) fn next_dies_at_start(&self) {
            self.next_dies.store(true, Ordering::SeqCst);
        }

        /// Whether the window of the launch `number`, counted from 0, has ended.
        pub(crate) fn window_ended(&self, number: usize) -> bool {
            let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
            ended.get(number).is_some_and(|flag| flag.load(Ordering::SeqCst))
        }

        /// Its windows are this test process: a connection from the test is the window.
        pub(crate) fn this_process() -> Self {
            let pid = std::process::id();
            let start_time = ProcessInfo::of(pid).ok().and_then(|process| process.start_time);
            assert!(start_time.is_some(), "(test process {pid}): expected a start time");
            Self::as_process(ProcessIdentity { pid, start_time })
        }

        /// Its windows are the process `identity`.
        pub(crate) fn as_process(identity: ProcessIdentity) -> Self {
            Self {
                identity,
                next_identities: Arc::new(Mutex::new(Vec::new())),
                ended: Arc::new(Mutex::new(Vec::new())),
                launches: Arc::new(AtomicUsize::new(0)),
                starts: Arc::new(Mutex::new(Vec::new())),
                comes_up_on: Arc::new(Mutex::new(None)),
                subscriptions: Arc::new(Mutex::new(Vec::new())),
                next_dies: Arc::new(AtomicBool::new(false)),
            }
        }

        /// Its next window is the process `identity`; the ones after are as before.
        pub(crate) fn next_as(&self, identity: ProcessIdentity) {
            self.next_identities.lock().unwrap_or_else(PoisonError::into_inner).push(identity);
        }

        /// How each window was asked to start, in order.
        pub(crate) fn starts(&self) -> Vec<WindowStart> {
            self.starts.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }

        /// Ends the window it started last.
        pub(crate) fn end_window(&self) {
            self.end_window_number(self.launches().saturating_sub(1));
        }

        /// Ends the window of the launch `number`, counted from 0.
        pub(crate) fn end_window_number(&self, number: usize) {
            let ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(flag) = ended.get(number) {
                flag.store(true, Ordering::SeqCst);
            }
        }

        pub(crate) fn launches(&self) -> usize {
            self.launches.load(Ordering::SeqCst)
        }
    }

    struct FakeWindow {
        identity: ProcessIdentity,
        ended: Arc<AtomicBool>,
    }

    impl LaunchedWindow for FakeWindow {
        fn identity(&self) -> ProcessIdentity {
            self.identity
        }

        fn has_ended(&mut self) -> bool {
            self.ended.load(Ordering::SeqCst)
        }

        fn end(&mut self) {
            self.ended.store(true, Ordering::SeqCst);
        }
    }

    impl WindowLauncher for FakeWindowLauncher {
        fn launch(&self, start: WindowStart) -> Result<Box<dyn LaunchedWindow>, ControlError> {
            self.starts.lock().unwrap_or_else(PoisonError::into_inner).push(start);
            let dies = self.next_dies.swap(false, Ordering::SeqCst);
            let ended = Arc::new(AtomicBool::new(dies));
            self.ended.lock().unwrap_or_else(PoisonError::into_inner).push(Arc::clone(&ended));
            self.launches.fetch_add(1, Ordering::SeqCst);
            let identity = {
                let mut next = self.next_identities.lock().unwrap_or_else(PoisonError::into_inner);
                if next.is_empty() { self.identity } else { next.remove(0) }
            };
            let hub = self.comes_up_on.lock().unwrap_or_else(PoisonError::into_inner).clone();
            if let Some(hub) = hub.filter(|_| !dies) {
                let subscription = hub.subscribe(Some(identity)).map_err(|refusal| {
                    ControlError::new(
                        ErrorCode::Failed,
                        format!("(fake window): expected a subscription | received: {refusal}"),
                    )
                })?;
                self.subscriptions
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(subscription);
            }
            Ok(Box::new(FakeWindow { identity, ended }))
        }
    }

    fn requester_as(process: ProcessIdentity) -> Requester {
        Requester {
            lineage: Some(Lineage {
                system: ProcessSystem::Host,
                process,
                process_group: None,
                session: TerminalSession::NotOnThisSystem,
                ancestors: Vec::new(),
            }),
            ..Requester::default()
        }
    }

    const WINDOW: ProcessIdentity = ProcessIdentity { pid: 4242, start_time: Some(77) };

    #[test]
    fn one_window_opens_and_a_second_request_raises_it() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let slot = WindowSlot::new(Box::new(launcher.clone()));
        let events = EventHub::default();
        let window_events = events.subscribe(Some(WINDOW)).unwrap();

        assert_eq!(slot.open(&events, true), Ok(false));
        assert_eq!(slot.open(&events, true), Ok(true));
        assert_eq!(launcher.launches(), 1, "(second request): expected no second window");
        assert_eq!(window_events.queued(), [Event::Raise]);

        launcher.end_window();
        assert_eq!(slot.open(&EventHub::default(), false), Ok(false), "(after it ended)");
        assert_eq!(launcher.launches(), 2);
        assert_eq!(
            launcher.starts(),
            [WindowStart { tray: true, hidden: false }, WindowStart { tray: false, hidden: false }],
            "(starts): expected each window shown, with the tray as asked"
        );
    }

    #[test]
    fn a_start_in_the_tray_is_hidden_and_a_later_open_raises_it() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let slot = WindowSlot::new(Box::new(launcher.clone()));
        let events = EventHub::default();
        let window_events = events.subscribe(Some(WINDOW)).unwrap();

        slot.start_in_tray().unwrap();
        slot.start_in_tray().unwrap();
        assert_eq!(launcher.launches(), 1, "(second start): expected the open window kept");
        assert_eq!(launcher.starts(), [WindowStart { tray: true, hidden: true }]);
        assert!(slot.is_window(&requester_as(WINDOW)), "(hidden in the tray): still the window");

        assert_eq!(slot.open(&events, true), Ok(true));
        assert_eq!(window_events.queued(), [Event::Raise]);
    }

    const FRESH: ProcessIdentity = ProcessIdentity { pid: 4343, start_time: Some(88) };

    /// A slot whose windows subscribe to the hub it returns as they start, with the window
    /// `WINDOW` open and the next one to start `FRESH`.
    fn slot_with_window_up() -> (FakeWindowLauncher, WindowSlot, Arc<EventHub>) {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let events = Arc::new(EventHub::default());
        launcher.windows_come_up_on(Arc::clone(&events));
        let slot = WindowSlot::new(Box::new(launcher.clone()))
            .waiting_for_replacements(Duration::from_millis(300));
        slot.open(&events, true).unwrap();
        launcher.next_as(FRESH);
        (launcher, slot, events)
    }

    #[test]
    fn the_window_replaced_hands_its_standing_to_a_new_one_hidden_in_the_tray() {
        let (launcher, slot, events) = slot_with_window_up();
        let old_subscription = events.subscribe(Some(WINDOW)).unwrap();

        slot.replace(&requester_as(WINDOW), &events).unwrap();

        assert_eq!(
            launcher.starts(),
            [WindowStart { tray: true, hidden: false }, WindowStart { tray: true, hidden: true }],
            "(replace-window): expected the new window started hidden in the tray"
        );
        assert!(slot.is_window(&requester_as(FRESH)), "(new process): expected it the window");
        assert!(!slot.is_window(&requester_as(WINDOW)), "(old process): expected a client");
        assert_eq!(
            old_subscription.try_next(),
            Err(mpsc::TryRecvError::Disconnected),
            "(old window's subscription): expected it ended"
        );
        assert_eq!(slot.open(&events, true), Ok(true), "(chaveiro gui): expected a raise");
        assert_eq!(launcher.launches(), 2, "(chaveiro gui): expected no third window");
    }

    #[test]
    fn a_raise_during_the_replacement_reaches_the_new_window_as_it_comes_up() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let events = Arc::new(EventHub::default());
        let slot = WindowSlot::new(Box::new(launcher.clone()))
            .waiting_for_replacements(Duration::from_secs(30));
        slot.open(&events, true).unwrap();
        let old_subscription = events.subscribe(Some(WINDOW)).unwrap();
        launcher.next_as(FRESH);

        thread::scope(|scope| {
            let replacing = scope.spawn(|| slot.replace(&requester_as(WINDOW), &events));
            // `chaveiro gui` while the new window is starting.
            while !slot.is_window(&requester_as(FRESH)) {
                thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(slot.open(&events, true), Ok(true));
            let fresh_subscription = events.subscribe(Some(FRESH)).unwrap();
            assert_eq!(replacing.join().unwrap(), Ok(()));
            assert_eq!(
                fresh_subscription.queued(),
                [Event::Raise],
                "(new window, hidden): expected the raise sent while it started"
            );
        });
        assert_eq!(old_subscription.queued(), [], "(old window): expected no raise");
    }

    #[test]
    fn a_new_window_that_dies_at_start_is_given_up_and_the_old_one_kept() {
        let (launcher, slot, events) = slot_with_window_up();
        launcher.next_dies_at_start();

        let refused = slot.replace(&requester_as(WINDOW), &events).unwrap_err();

        assert_eq!(
            refused.message,
            "(replace-window): expected the new window to come up in the tray | received: it \
             ended"
        );
        assert!(slot.is_window(&requester_as(WINDOW)), "(old process): expected the window");
        assert!(!slot.is_window(&requester_as(FRESH)), "(dead process): expected no window");
    }

    #[test]
    fn a_new_window_that_never_subscribes_is_ended_and_the_old_one_kept() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let events = Arc::new(EventHub::default());
        let slot = WindowSlot::new(Box::new(launcher.clone()))
            .waiting_for_replacements(Duration::from_millis(200));
        slot.open(&events, true).unwrap();
        let old_subscription = events.subscribe(Some(WINDOW)).unwrap();
        launcher.next_as(FRESH);

        let refused = slot.replace(&requester_as(WINDOW), &events).unwrap_err();
        assert_eq!(
            refused.message,
            "(replace-window): expected the new window to come up in the tray | received: no \
             subscription in time"
        );
        assert!(launcher.window_ended(1), "(new window that never came up): expected it ended");
        assert!(slot.is_window(&requester_as(WINDOW)), "(old process): expected the window");
        assert_eq!(slot.open(&events, true), Ok(true));
        assert_eq!(old_subscription.queued(), [Event::Raise], "(old window): expected it raised");
    }

    /// A slot with the window `WINDOW` open, subscribed through the returned subscription,
    /// whose next window `FRESH` subscribes only when the test does it, and which waits
    /// `wait` for it.
    fn slot_replacing_into_a_silent_window(
        wait: Duration,
    ) -> (FakeWindowLauncher, WindowSlot, EventHub, crate::events::Subscription) {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let events = EventHub::default();
        let slot = WindowSlot::new(Box::new(launcher.clone())).waiting_for_replacements(wait);
        slot.open(&events, true).unwrap();
        let old_subscription = events.subscribe(Some(WINDOW)).unwrap();
        launcher.next_as(FRESH);
        (launcher, slot, events, old_subscription)
    }

    /// Waits until the slot took `FRESH` for its window, as `replace` does at once.
    fn until_fresh_is_the_window(slot: &WindowSlot) {
        while !slot.is_window(&requester_as(FRESH)) {
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn a_raise_during_a_failed_replacement_goes_back_to_the_old_window() {
        let (launcher, slot, events, old_subscription) =
            slot_replacing_into_a_silent_window(Duration::from_millis(500));

        let refused = thread::scope(|scope| {
            let replacing = scope.spawn(|| slot.replace(&requester_as(WINDOW), &events));
            until_fresh_is_the_window(&slot);
            // `chaveiro gui` while the new window starts, which never comes up.
            assert_eq!(slot.open(&events, true), Ok(true));
            replacing.join().unwrap()
        });

        assert!(
            refused.is_err(),
            "(new window silent): expected a refusal | received: {refused:?}"
        );
        assert!(launcher.window_ended(1), "(new window): expected it ended");
        assert_eq!(
            old_subscription.queued(),
            [Event::Raise],
            "(old window, the window again): expected the raise handed back"
        );
    }

    #[test]
    fn a_new_window_outliving_the_old_one_stays_the_window() {
        let (launcher, slot, events, _old_subscription) =
            slot_replacing_into_a_silent_window(Duration::from_millis(300));

        let refused = thread::scope(|scope| {
            let replacing = scope.spawn(|| slot.replace(&requester_as(WINDOW), &events));
            until_fresh_is_the_window(&slot);
            // The old window heard it was no longer the window and ended.
            launcher.end_window_number(0);
            assert_eq!(slot.open(&events, true), Ok(true), "(chaveiro gui): expected a raise");
            replacing.join().unwrap()
        });

        assert!(refused.is_err(), "(new window late): expected a refusal | received: {refused:?}");
        assert!(!launcher.window_ended(1), "(new window, old one gone): expected it kept running");
        assert!(slot.is_window(&requester_as(FRESH)), "(new process): expected it the window");
        let fresh_subscription = events.subscribe(Some(FRESH)).unwrap();
        assert_eq!(
            fresh_subscription.queued(),
            [Event::Raise],
            "(new window, subscribing late): expected the raise sent while it started"
        );
    }

    #[test]
    fn an_old_window_not_taken_back_loses_its_subscription() {
        let (launcher, slot, events, old_subscription) =
            slot_replacing_into_a_silent_window(Duration::from_secs(30));
        let other = ProcessIdentity { pid: 4444, start_time: Some(99) };
        launcher.next_as(other);

        let refused = thread::scope(|scope| {
            let replacing = scope.spawn(|| slot.replace(&requester_as(WINDOW), &events));
            until_fresh_is_the_window(&slot);
            // The new window ends and another opens before the wait sees it.
            let another = launcher.launch(WindowStart { tray: true, hidden: false }).unwrap();
            *slot.current.lock().unwrap() = Some(another);
            replacing.join().unwrap()
        });

        assert!(refused.is_err(), "(new window gone): expected a refusal | received: {refused:?}");
        assert!(
            slot.is_window(&requester_as(other)),
            "(window opened meanwhile): expected it kept"
        );
        assert_eq!(
            old_subscription.try_next(),
            Err(mpsc::TryRecvError::Disconnected),
            "(old window, not taken back): expected its subscription ended"
        );
    }

    #[test]
    fn a_raise_held_for_the_old_window_passes_to_the_new_one() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let events = EventHub::default();
        let slot = WindowSlot::new(Box::new(launcher.clone()))
            .waiting_for_replacements(Duration::from_secs(30));
        slot.open(&events, true).unwrap();
        launcher.next_as(FRESH);
        // `chaveiro gui` while the old window is between subscriptions: held for it.
        events.publish_to_window(&Event::Raise, WINDOW);

        let fresh_subscription = thread::scope(|scope| {
            let replacing = scope.spawn(|| slot.replace(&requester_as(WINDOW), &events));
            until_fresh_is_the_window(&slot);
            let fresh_subscription = events.subscribe(Some(FRESH)).unwrap();
            assert_eq!(replacing.join().unwrap(), Ok(()));
            fresh_subscription
        });

        assert_eq!(
            fresh_subscription.queued(),
            [Event::Raise],
            "(new window): expected the raise held for the old one"
        );
    }

    #[test]
    fn a_replaced_window_is_kept_until_it_ends_and_then_reaped() {
        let (launcher, slot, events) = slot_with_window_up();
        slot.replace(&requester_as(WINDOW), &events).unwrap();
        let kept = || slot.replaced.lock().unwrap().len();

        drop(slot.open_window());
        assert_eq!(kept(), 1, "(old window running): expected it kept unreaped");
        launcher.end_window_number(0);
        drop(slot.open_window());
        assert_eq!(kept(), 0, "(old window ended): expected it reaped");
        assert!(
            slot.open_window().is_some(),
            "(old window ended): expected the new window still open"
        );
    }

    #[test]
    fn only_the_window_can_have_itself_replaced() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let slot = WindowSlot::new(Box::new(launcher.clone()));
        let events = EventHub::default();
        let before_any = slot.replace(&requester_as(WINDOW), &events).unwrap_err();
        assert_eq!(before_any.code, ErrorCode::NotAllowed, "(no window yet): {before_any:?}");

        slot.open(&events, true).unwrap();
        let other = ProcessIdentity { pid: 4242, start_time: Some(78) };
        let refused = slot.replace(&requester_as(other), &events).unwrap_err();
        assert_eq!(
            refused.message,
            "(replace-window): expected a request from the agent's window | received: one from \
             another process"
        );
        assert_eq!(
            slot.replace(&Requester::default(), &events).unwrap_err().code,
            ErrorCode::NotAllowed
        );
        assert_eq!(launcher.launches(), 1, "(refused replacements): expected no window started");
        assert!(slot.is_window(&requester_as(WINDOW)), "(refused): expected the window kept");
    }

    #[test]
    fn a_window_start_names_its_command_line() {
        let cases = [
            (WindowStart { tray: false, hidden: false }, Vec::<&str>::new()),
            (WindowStart { tray: false, hidden: true }, Vec::new()),
            (WindowStart { tray: true, hidden: false }, vec!["--tray"]),
            (WindowStart { tray: true, hidden: true }, vec!["--tray", "--hidden"]),
        ];
        for (start, expected) in cases {
            assert_eq!(start.arguments(), expected, "({start:?}): expected these arguments");
        }
    }

    #[test]
    fn the_window_is_the_process_started_by_id_and_start_time_while_it_runs() {
        let launcher = FakeWindowLauncher::as_process(WINDOW);
        let slot = WindowSlot::new(Box::new(launcher.clone()));
        assert!(!slot.is_window(&requester_as(WINDOW)), "(before any window)");

        slot.open(&EventHub::default(), true).unwrap();
        assert!(slot.is_window(&requester_as(WINDOW)));
        let reused = ProcessIdentity { start_time: Some(78), ..WINDOW };
        assert!(!slot.is_window(&requester_as(reused)), "(same id, other start time)");
        let unknown_start = ProcessIdentity { start_time: None, ..WINDOW };
        assert!(!slot.is_window(&requester_as(unknown_start)), "(start time unread)");
        assert!(!slot.is_window(&Requester::default()), "(anonymous peer)");

        launcher.end_window();
        assert!(!slot.is_window(&requester_as(WINDOW)), "(after it ended)");
    }

    #[test]
    fn a_window_launched_without_a_start_time_is_never_the_window() {
        let launcher =
            FakeWindowLauncher::as_process(ProcessIdentity { pid: 4242, start_time: None });
        let slot = WindowSlot::new(Box::new(launcher));
        slot.open(&EventHub::default(), true).unwrap();
        let anyone = ProcessIdentity { pid: 4242, start_time: None };
        assert!(!slot.is_window(&requester_as(anyone)));
    }

    #[test]
    fn a_missing_window_program_is_named() {
        let program = std::env::temp_dir().join("chaveiro-no-such-window-program");
        let refused = ProgramWindowLauncher::new(program.clone())
            .launch(WindowStart::default())
            .map(|_| ())
            .unwrap_err();
        assert_eq!(
            refused.message,
            format!(
                "(window {}): expected the window program to start | received: no such file",
                program.display()
            )
        );
    }

    #[test]
    fn a_window_program_that_changed_since_the_start_is_refused_and_audited() {
        use chaveiro_core::audit::AuditSink;

        use crate::helpers::tests::CollectedAudit;
        use crate::helpers::{HelperGuard, SystemHelperFiles};
        use crate::test_support::ScratchDirectory;

        let directory = ScratchDirectory::created("window-changed");
        let program = directory.path().join("chaveiro-gui");
        std::fs::write(&program, b"window A").unwrap();
        let audit = Arc::new(CollectedAudit::default());
        let guard = Arc::new(HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        ));
        let launcher = ProgramWindowLauncher::new(program.clone()).guarded(Arc::clone(&guard));

        // Swapped after the start. The launch stops at the check, before it asks for a
        // session or starts anything: the file is not a program that could run.
        std::fs::write(&program, b"window B").unwrap();
        let refused = launcher.launch(WindowStart::default()).map(|_| ()).unwrap_err();
        assert_eq!(refused.code, ErrorCode::Failed);
        assert!(
            refused.message.starts_with(&format!(
                "(window {}): expected the window program to start | received: it changed since \
                 the agent started (",
                program.display()
            )),
            "(swapped window program): expected the refusal to say so | received: {}",
            refused.message
        );
        assert_eq!(audit.events().len(), 1, "(swapped window program): expected one audit entry");
        assert!(guard.problem().is_some(), "(swapped window program): expected a status problem");
    }

    /// An upgrade can take the window program's path away for a moment, or for good. The
    /// guard holds the program it recorded, so the launch is not refused for a missing path.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_window_program_whose_path_is_gone_is_still_launched_from_the_held_file() {
        use std::os::unix::fs::PermissionsExt;

        use chaveiro_core::audit::AuditSink;

        use crate::helpers::tests::CollectedAudit;
        use crate::helpers::{HelperGuard, SystemHelperFiles};
        use crate::test_support::ScratchDirectory;

        let directory = ScratchDirectory::created("window-path-gone");
        let program = directory.path().join("chaveiro-gui");
        std::fs::copy("/bin/sh", &program).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        let audit = Arc::new(CollectedAudit::default());
        let guard = Arc::new(HelperGuard::record(
            program.clone(),
            Arc::new(SystemHelperFiles),
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        ));
        let launcher = ProgramWindowLauncher::new(program.clone()).guarded(guard);

        std::fs::remove_file(&program).unwrap();
        // A machine without a graphical session refuses further on, for want of one; what
        // must not happen is the refusal for a path that is not there.
        if let Err(refused) = launcher.launch(WindowStart::default()).map(|_| ()) {
            assert!(
                !refused.message.contains("no such file"),
                "(window program removed after the start): expected the held file to be \
                 launched | received: {}",
                refused.message
            );
        }
        assert_eq!(audit.events(), [], "(window program removed): expected no audit entry");
    }

    /// A slot whose window is `WINDOW`, watched by a guard over `tracing`, and the audit log
    /// the guard writes to.
    fn watched_slot(
        tracing: &Arc<crate::helpers::tests::FakeProcessTracing>,
    ) -> (WindowSlot, Arc<crate::helpers::tests::CollectedAudit>) {
        use chaveiro_core::audit::AuditSink;

        use crate::helpers::tests::{CollectedAudit, FakeHelperFiles};
        use crate::helpers::{HelperFiles, HelperGuard, ProcessTracing};

        let audit = Arc::new(CollectedAudit::default());
        let guard = HelperGuard::record(
            PathBuf::from("/opt/chaveiro/chaveiro-gui"),
            Arc::new(FakeHelperFiles::default()) as Arc<dyn HelperFiles>,
            Arc::clone(&audit) as Arc<dyn AuditSink>,
        )
        .with_tracing(Arc::clone(tracing) as Arc<dyn ProcessTracing>);
        let slot = WindowSlot::new(Box::new(FakeWindowLauncher::as_process(WINDOW)))
            .watched_by(Arc::new(guard));
        slot.open(&EventHub::default(), true).unwrap();
        (slot, audit)
    }

    #[test]
    fn a_window_with_a_program_attached_is_not_the_window_and_is_audited_once() {
        use crate::helpers::tests::FakeProcessTracing;

        let tracing = Arc::new(FakeProcessTracing::attached_by(777));
        let (slot, audit) = watched_slot(&tracing);

        for request in 1..=3 {
            assert!(
                !slot.is_window(&requester_as(WINDOW)),
                "(request {request}): expected a window with a tracer to be no window"
            );
        }

        let events = audit.events();
        assert_eq!(events.len(), 1, "(three requests): expected one audit entry | {events:?}");
        assert_eq!(events[0].reason.as_deref(), Some("helper-traced"));
        assert_eq!(events[0].subject.as_deref(), Some("chaveiro-gui"));
        assert_eq!(tracing.asked(), [4242; 3], "(three requests): expected a look at each");
    }

    #[test]
    fn a_window_nothing_is_attached_to_is_the_window_and_nothing_is_audited() {
        use crate::helpers::tests::FakeProcessTracing;

        let tracing = Arc::new(FakeProcessTracing::nothing_attached());
        let (slot, audit) = watched_slot(&tracing);

        assert!(slot.is_window(&requester_as(WINDOW)));
        assert_eq!(audit.events(), []);
        // Another process is not asked about: it is no window either way.
        let other = ProcessIdentity { pid: 1, start_time: Some(5) };
        assert!(!slot.is_window(&requester_as(other)));
        assert_eq!(tracing.asked(), [4242], "(other process): expected no look at it");
    }

    #[test]
    fn a_window_whose_attachments_cannot_be_read_is_not_the_window() {
        use crate::helpers::tests::FakeProcessTracing;

        let tracing =
            Arc::new(FakeProcessTracing::unreadable(std::io::ErrorKind::PermissionDenied));
        let (slot, audit) = watched_slot(&tracing);

        assert!(!slot.is_window(&requester_as(WINDOW)));
        assert_eq!(audit.events()[0].reason.as_deref(), Some("helper-unchecked"));
    }

    #[test]
    fn the_window_launcher_follows_the_language_it_is_given() {
        let chosen = Arc::new(LanguageCell::new(chaveiro_i18n::Language::English));
        let launcher =
            ProgramWindowLauncher::new(PathBuf::from("chaveiro-gui")).speaking(Arc::clone(&chosen));

        chosen.set(chaveiro_i18n::Language::BrazilianPortuguese);

        // `launch` passes this value as `CHAVEIRO_LANGUAGE`; it needs a display to run.
        assert_eq!(launcher.language.get().tag(), "pt-BR");
    }

    #[test]
    fn the_window_program_is_beside_this_executable() {
        let launcher = ProgramWindowLauncher::beside_this_executable();
        let directory = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        assert_eq!(launcher.program.parent(), Some(directory.as_path()));
        let name = launcher.program.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.starts_with("chaveiro-gui"), "received: {name}");
    }
}
