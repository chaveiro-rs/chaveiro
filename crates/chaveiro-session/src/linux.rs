// SPDX-License-Identifier: MIT OR Apache-2.0

//! Linux: logind on the system bus and the screen savers on the session bus.
//!
//! Each bus that has an address gets a connection and a reader thread. The system bus carries
//! logind's `PrepareForSleep`, `PrepareForShutdown` and `SessionRemoved`, and, when this
//! process belongs to a logind session, that session's `Lock`/`Unlock` signals and
//! `LockedHint` changes. The session bus carries `ActiveChanged` from the freedesktop and
//! GNOME screen savers, which covers desktops that never set `LockedHint`.
//!
//! logind does not wait for a signal's listeners unless they hold an inhibitor. The system
//! bus reader holds a `delay` inhibitor for sleep and shutdown: on `PrepareForSleep(true)`
//! or `PrepareForShutdown(true)` it runs the callback, which locks, and only then closes
//! the inhibitor's descriptor so logind goes on. On `PrepareForSleep(false)`, a cancelled
//! shutdown, or a new logind, it takes a new one.
//!
//! A reader whose bus hangs up, as one that restarts does, connects and subscribes again
//! after a pause. The signals sent in between are lost, and the suspend state says so. A bus
//! that is not there at the start is tried again in the same way while the other one works.
//!
//! The session is asked for at the start and again when logind starts or reports a new or
//! removed one: an agent that runs before the user logs in watches the session of that login.
//!
//! Dropping the monitor shuts the sockets down, which wakes each blocked reader with
//! end-of-file, and then joins the readers.

#![allow(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::mem;
use std::net::Shutdown;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::dbus::{
    self, BUS_INTERFACE, BUS_NAME, BUS_PATH, BusAddress, Call, Connection, Endian, Message,
    MessageType, Writer,
};
use crate::delivery::Delivery;
use crate::{SessionEvent, SuspendWait, SuspendWaitReader};

const SYSTEM_BUS_DEFAULT: &str = "unix:path=/run/dbus/system_bus_socket";
/// How long connecting and subscribing may block on an unresponsive bus.
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a reader without a connection waits before it connects again. The wait doubles
/// after each failure, up to [`RECONNECT_LONGEST_WAIT`].
const RECONNECT_FIRST_WAIT: Duration = Duration::from_secs(1);
const RECONNECT_LONGEST_WAIT: Duration = Duration::from_secs(30);

const LOGIN1: &str = "org.freedesktop.login1";
const LOGIN1_PATH: &str = "/org/freedesktop/login1";
/// The parent of every session object.
const SESSIONS_PATH: &str = "/org/freedesktop/login1/session";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
const SCREEN_SAVERS: [&str; 2] = ["org.freedesktop.ScreenSaver", "org.gnome.ScreenSaver"];
/// What the delay inhibitor holds back: a suspend and a shutdown both lock first.
const INHIBIT_WHAT: &str = "sleep:shutdown";
const INHIBIT_WHO: &str = "chaveiro";
const INHIBIT_WHY: &str = "Lock the vault and keys before sleeping or shutting down";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bus {
    System,
    Session,
}

impl fmt::Display for Bus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Bus::System => "system",
            Bus::Session => "session",
        })
    }
}

/// The addresses to try for one bus, and where they came from, for error messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BusCandidates {
    pub(crate) bus: Bus,
    pub(crate) addresses: Vec<BusAddress>,
    pub(crate) source: String,
}

impl BusCandidates {
    /// `DBUS_SYSTEM_BUS_ADDRESS` when set, else the well-known socket.
    fn system(variable: Option<OsString>) -> BusCandidates {
        match variable {
            Some(value) => {
                let text = value.to_string_lossy().into_owned();
                BusCandidates {
                    bus: Bus::System,
                    addresses: BusAddress::parse_list(&text),
                    source: format!("DBUS_SYSTEM_BUS_ADDRESS={text}"),
                }
            }
            None => BusCandidates {
                bus: Bus::System,
                addresses: BusAddress::parse_list(SYSTEM_BUS_DEFAULT),
                source: "the default system bus address".to_owned(),
            },
        }
    }

    /// `DBUS_SESSION_BUS_ADDRESS`, then `$XDG_RUNTIME_DIR/bus`, where systemd puts the user
    /// bus when the variable is missing or names no Unix socket.
    fn session(variable: Option<OsString>, runtime_directory: Option<OsString>) -> BusCandidates {
        let text = variable.map(|value| value.to_string_lossy().into_owned());
        let mut addresses = text.as_deref().map(BusAddress::parse_list).unwrap_or_default();
        let mut sources = Vec::new();
        if let Some(text) = &text {
            sources.push(format!("DBUS_SESSION_BUS_ADDRESS={text}"));
        }
        if addresses.is_empty()
            && let Some(directory) = runtime_directory
        {
            let mut socket = PathBuf::from(directory);
            socket.push("bus");
            sources.push(format!("XDG_RUNTIME_DIR ({})", socket.display()));
            addresses.push(BusAddress::Path(socket));
        }
        if sources.is_empty() {
            sources.push("DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR, both unset".to_owned());
        }
        BusCandidates { bus: Bus::Session, addresses, source: sources.join(" and ") }
    }
}

pub(crate) struct Monitor {
    readers: Vec<(Arc<ReaderStop>, JoinHandle<()>)>,
    /// Whether the system bus reader holds the inhibitor, which it updates.
    suspend_wait: SuspendWaitReader,
}

impl Monitor {
    pub(crate) fn start(delivery: Arc<Delivery>) -> io::Result<Monitor> {
        let candidates = [
            BusCandidates::system(env::var_os("DBUS_SYSTEM_BUS_ADDRESS")),
            BusCandidates::session(
                env::var_os("DBUS_SESSION_BUS_ADDRESS"),
                env::var_os("XDG_RUNTIME_DIR"),
            ),
        ];
        Monitor::start_on(&candidates, effective_user_id(), &delivery)
    }

    /// Connects to every bus it can and starts a reader for each bus with an address, which
    /// goes on trying if the bus is not there yet. Fails only if none works.
    pub(crate) fn start_on(
        candidates: &[BusCandidates],
        user_id: u32,
        delivery: &Arc<Delivery>,
    ) -> io::Result<Monitor> {
        let mut monitor = Monitor {
            readers: Vec::new(),
            suspend_wait: SuspendWaitReader::new(SuspendWait::Racing(NO_SYSTEM_BUS.to_owned())),
        };
        let mut failures = Vec::new();
        let mut watching = false;
        for candidate in candidates {
            let reader = BusReader {
                candidates: candidate.clone(),
                user_id,
                delivery: Arc::clone(delivery),
                suspend_wait: monitor.suspend_wait.clone(),
                stop: Arc::new(ReaderStop::default()),
            };
            let subscribed = reader.connect().map_err(|failure| failures.push(failure)).ok();
            if candidate.addresses.is_empty() {
                continue;
            }
            let connected = subscribed.is_some();
            let stop = Arc::clone(&reader.stop);
            let started = thread::Builder::new()
                .name(format!("chaveiro-session-{}", candidate.bus))
                .spawn(move || reader.run(subscribed));
            match started {
                Ok(thread) => {
                    monitor.readers.push((stop, thread));
                    watching |= connected;
                }
                Err(error) => {
                    failures.push(format!("{} bus reader thread: {error}", candidate.bus));
                }
            }
        }
        if !watching {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                format!(
                    "(D-Bus): expected a reachable system or session bus | received: {}",
                    failures.join("; ")
                ),
            ));
        }
        Ok(monitor)
    }

    pub(crate) fn suspend_wait_reader(&self) -> SuspendWaitReader {
        self.suspend_wait.clone()
    }

    #[cfg(test)]
    fn suspend_wait(&self) -> SuspendWait {
        self.suspend_wait.get()
    }
}

/// Stops one reader from `Drop`, whether it reads, connects or waits to connect again.
#[derive(Default)]
struct ReaderStop {
    state: Mutex<ReaderStopState>,
    stopped: Condvar,
}

#[derive(Default)]
struct ReaderStopState {
    stopped: bool,
    /// A handle to the socket the reader uses now.
    socket: Option<UnixStream>,
}

impl ReaderStop {
    /// Makes `socket` the one [`ReaderStop::stop`] shuts down; an error once stopped.
    fn watch_socket(&self, socket: UnixStream) -> io::Result<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stopped {
            return Err(io::Error::other(STOPPED));
        }
        state.socket = Some(socket);
        Ok(())
    }

    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.stopped = true;
        if let Some(socket) = state.socket.take() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        self.stopped.notify_all();
    }

    /// Waits for `wait` or until stopped, and returns whether it was stopped.
    fn stopped_within(&self, wait: Duration) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (state, _) = self
            .stopped
            .wait_timeout_while(state, wait, |state| !state.stopped)
            .unwrap_or_else(PoisonError::into_inner);
        state.stopped
    }
}

/// What one reader thread needs to listen on its bus and to come back to it.
struct BusReader {
    candidates: BusCandidates,
    user_id: u32,
    delivery: Arc<Delivery>,
    /// Shared with [`Monitor::suspend_wait_reader`].
    suspend_wait: SuspendWaitReader,
    stop: Arc<ReaderStop>,
}

impl BusReader {
    /// Delivers events until the monitor stops, over a new connection whenever the bus hangs
    /// up, and over a first one when the start gave none.
    fn run(self, mut subscribed: Option<SubscribedBus>) {
        let mut wait = RECONNECT_FIRST_WAIT;
        loop {
            if let Some(mut bus) = subscribed {
                bus.deliver_until_hang_up(&self.delivery);
                if self.stop.stopped_within(Duration::ZERO) {
                    return;
                }
                if let Some(inhibitor) = &mut bus.inhibitor {
                    // logind would wait for a lock that no signal starts any more.
                    inhibitor.release(BUS_LOST);
                }
                wait = RECONNECT_FIRST_WAIT;
            }
            if self.stop.stopped_within(wait) {
                return;
            }
            subscribed = self.connect().ok();
            wait = (wait * 2).min(RECONNECT_LONGEST_WAIT);
        }
    }

    /// Tries each address in turn; the first that accepts the subscriptions wins.
    fn connect(&self) -> Result<SubscribedBus, String> {
        let BusCandidates { bus, addresses, source } = &self.candidates;
        if addresses.is_empty() {
            return Err(format!("{bus} bus: no unix:path or unix:abstract address in {source}"));
        }
        let mut errors = Vec::new();
        for address in addresses {
            match self.connect_to(address) {
                Ok(subscribed) => return Ok(subscribed),
                Err(error) => errors.push(format!("{address} ({error})")),
            }
        }
        Err(format!("{bus} bus from {source}: {}", errors.join(", ")))
    }

    fn connect_to(&self, address: &BusAddress) -> io::Result<SubscribedBus> {
        let stream = address.connect()?;
        // Before the handshake, so that a bus which does not answer cannot hold up `Drop`.
        self.stop.watch_socket(stream.try_clone()?)?;
        let mut connection = Connection::open(stream, self.user_id, SETUP_TIMEOUT)?;
        let watch = subscribe(&mut connection, self.candidates.bus)?;
        connection.wait_without_timeout()?;
        let inhibitor = match watch {
            Watch::System(_) => Some(SleepInhibitor::new(self.suspend_wait.clone())),
            Watch::Session => None,
        };
        let mut subscribed = SubscribedBus { connection, watch, inhibitor };
        // The inhibitor comes after the subscriptions, so that the PrepareForSleep it waits
        // for cannot go unheard.
        subscribed.follow_up();
        Ok(subscribed)
    }
}

/// A connection with its subscriptions in place.
struct SubscribedBus {
    connection: Connection,
    watch: Watch,
    /// On the system bus only. Its descriptor closes with the reader thread.
    inhibitor: Option<SleepInhibitor>,
}

impl SubscribedBus {
    /// Ends when `Drop` shuts the socket down or the bus hangs up.
    fn deliver_until_hang_up(&mut self, delivery: &Delivery) {
        while let Ok(message) = self.connection.next_message() {
            if let Some(event) = self.watch.event_for(&message) {
                delivery.deliver(event);
            }
            // After the callback has returned: logind goes on to sleep once the descriptor
            // is closed.
            self.follow_up();
        }
    }

    /// Does what the last message asked for, or the first subscription.
    fn follow_up(&mut self) {
        let Watch::System(watch) = &mut self.watch else { return };
        if let (Some(step), Some(inhibitor)) = (watch.inhibitor_step.take(), &mut self.inhibitor) {
            match step {
                InhibitorStep::Take => inhibitor.take(&mut self.connection),
                InhibitorStep::Release(reason) => inhibitor.release(reason),
            }
        }
        // A lookup that fails leaves the session watched so far: a logind that is slow to
        // answer must not stop its `Lock` from counting.
        if mem::take(&mut watch.look_up_session)
            && let Ok(path) = own_session(&mut self.connection)
        {
            watch.session_path = Some(path);
        }
    }
}

/// Asks logind for the session of this process or, for a process outside every session such
/// as a systemd user service, the one its user's display is on. A system service, a container
/// or a shell started by `wsl.exe` may have neither; the manager signals still apply.
fn own_session(connection: &mut Connection) -> io::Result<String> {
    let call = Call {
        destination: LOGIN1,
        path: LOGIN1_PATH,
        interface: MANAGER,
        member: "GetSession",
        signature: "s",
        body: &dbus::string_body("auto"),
    };
    let (reply, _descriptors) = connection.call_within(call, SETUP_TIMEOUT)?;
    reply.body().object_path().map(str::to_owned)
}

const NO_SYSTEM_BUS: &str = "the system bus could not be reached";
const BUS_LOST: &str = "the system bus connection dropped, and events are missed until it is back";
const NO_LOGIND: &str = "logind is not running";
const RELEASED: &str = "released for the suspend or shutdown in progress";
const STOPPED: &str = "the session monitor has stopped";

/// What to do with the inhibitor after a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InhibitorStep {
    /// Take a new one: a resume, a cancelled shutdown, or a new logind. One still held is
    /// closed once the new one is.
    Take,
    /// Close it, for the reason given.
    Release(&'static str),
}

impl InhibitorStep {
    /// After `PrepareForSleep` or `PrepareForShutdown` with `starting`.
    fn for_prepare(starting: bool) -> InhibitorStep {
        if starting { InhibitorStep::Release(RELEASED) } else { InhibitorStep::Take }
    }

    /// For the logind that owns the bus name now, if any.
    fn for_login1_owner(owner: Option<&str>) -> InhibitorStep {
        if owner.is_some() { InhibitorStep::Take } else { InhibitorStep::Release(NO_LOGIND) }
    }
}

/// logind's `delay` inhibitor for sleep and shutdown, held as the descriptor `Inhibit`
/// returned: logind waits until it is closed, up to its `InhibitDelayMaxSec`.
struct SleepInhibitor {
    held: Option<OwnedFd>,
    /// Shared with [`Monitor::suspend_wait_reader`].
    state: SuspendWaitReader,
}

impl SleepInhibitor {
    fn new(state: SuspendWaitReader) -> SleepInhibitor {
        SleepInhibitor { held: None, state }
    }

    /// Asks logind for a new inhibitor. Without one the monitor works as before, with the
    /// callback racing the suspend, and the state says why.
    fn take(&mut self, connection: &mut Connection) {
        match inhibit(connection) {
            Ok(descriptor) => {
                // Replacing closes the old descriptor, if any, after the new one is held.
                self.held = Some(descriptor);
                self.state.set(SuspendWait::Inhibitor);
            }
            Err(reason) => self.release(&reason),
        }
    }

    fn release(&mut self, reason: &str) {
        // The state first, so that it never claims an inhibitor already closed.
        self.state.set(SuspendWait::Racing(reason.to_owned()));
        self.held = None;
    }
}

/// Calls `Inhibit(what, who, why, "delay")` and returns the descriptor of the reply, or
/// why there is none.
fn inhibit(connection: &mut Connection) -> Result<OwnedFd, String> {
    if !connection.passes_descriptors() {
        return Err("the system bus does not pass file descriptors".to_owned());
    }
    let mut body = Writer::new(Endian::NATIVE);
    for argument in [INHIBIT_WHAT, INHIBIT_WHO, INHIBIT_WHY, "delay"] {
        body.string(argument);
    }
    let call = Call {
        destination: LOGIN1,
        path: LOGIN1_PATH,
        interface: MANAGER,
        member: "Inhibit",
        signature: "ssss",
        body: &body.into_bytes(),
    };
    let refused = |error: &dyn fmt::Display| format!("no delay inhibitor from logind: {error}");
    let (reply, descriptors) =
        connection.call_within(call, SETUP_TIMEOUT).map_err(|error| refused(&error))?;
    if reply.signature != "h" {
        return Err(refused(&format!(
            "(Inhibit): expected a reply of signature h | received: {:?}",
            reply.signature
        )));
    }
    let index = reply.body().unix_fd_index().map_err(|error| refused(&error))?;
    let count = descriptors.len();
    usize::try_from(index).ok().and_then(|index| descriptors.into_iter().nth(index)).ok_or_else(
        || {
            refused(&format!(
                "(Inhibit): expected a descriptor index under {count} | received: {index}"
            ))
        },
    )
}

impl Drop for Monitor {
    fn drop(&mut self) {
        // A reader that holds the inhibitor closes it as it exits; a reader of the state
        // must not go on reading that a suspend waits.
        let stopped = || SuspendWait::Racing(STOPPED.to_owned());
        self.suspend_wait.set(stopped());
        for (stop, _) in &self.readers {
            stop.stop();
        }
        // A callback that drops the monitor runs on a reader thread. That thread cannot join
        // itself, and the other reader may be waiting for the delivery lock the callback
        // holds, so nothing is joined; the shut-down readers exit on their own.
        let current = thread::current().id();
        if self.readers.iter().any(|(_, reader)| reader.thread().id() == current) {
            return;
        }
        for (_, reader) in self.readers.drain(..) {
            let _ = reader.join();
        }
        // Again, over whatever a reader set while it was being stopped.
        self.suspend_wait.set(stopped());
    }
}

fn effective_user_id() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn subscribe(connection: &mut Connection, bus: Bus) -> io::Result<Watch> {
    match bus {
        Bus::System => {
            add_match(
                connection,
                &format!(
                    "type='signal',sender='{BUS_NAME}',path='{BUS_PATH}',\
                     interface='{BUS_INTERFACE}',member='NameOwnerChanged',arg0='{LOGIN1}'"
                ),
            )?;
            // Without logind nothing is reported until it starts and NameOwnerChanged
            // names its owner.
            let login1_owner = connection
                .call(Call {
                    destination: BUS_NAME,
                    path: BUS_PATH,
                    interface: BUS_INTERFACE,
                    member: "GetNameOwner",
                    signature: "s",
                    body: &dbus::string_body(LOGIN1),
                })
                .and_then(|reply| reply.body().string().map(str::to_owned))
                .ok();
            for member in ["PrepareForSleep", "PrepareForShutdown", "SessionNew", "SessionRemoved"]
            {
                add_match(
                    connection,
                    &format!(
                        "type='signal',sender='{LOGIN1}',path='{LOGIN1_PATH}',\
                         interface='{MANAGER}',member='{member}'"
                    ),
                )?;
            }
            // Of every session, as the caller's own may change; the watch tells them apart.
            for member in [
                format!("interface='{SESSION}'"),
                format!("interface='{PROPERTIES}',member='PropertiesChanged',arg0='{SESSION}'"),
            ] {
                add_match(
                    connection,
                    &format!(
                        "type='signal',sender='{LOGIN1}',path_namespace='{SESSIONS_PATH}',{member}"
                    ),
                )?;
            }
            let inhibitor_step = Some(InhibitorStep::for_login1_owner(login1_owner.as_deref()));
            Ok(Watch::System(SystemWatch {
                login1_owner,
                session_path: None,
                inhibitor_step,
                look_up_session: true,
            }))
        }
        Bus::Session => {
            for interface in SCREEN_SAVERS {
                add_match(
                    connection,
                    &format!("type='signal',interface='{interface}',member='ActiveChanged'"),
                )?;
            }
            Ok(Watch::Session)
        }
    }
}

fn add_match(connection: &mut Connection, rule: &str) -> io::Result<()> {
    connection
        .call(Call {
            destination: BUS_NAME,
            path: BUS_PATH,
            interface: BUS_INTERFACE,
            member: "AddMatch",
            signature: "s",
            body: &dbus::string_body(rule),
        })
        .map(drop)
}

/// Turns the signals of one bus into events.
pub(crate) enum Watch {
    System(SystemWatch),
    Session,
}

impl Watch {
    pub(crate) fn event_for(&mut self, message: &Message) -> Option<SessionEvent> {
        if message.message_type != MessageType::Signal {
            return None;
        }
        match self {
            Watch::System(watch) => watch.event_for(message),
            Watch::Session => screen_saver_event(message),
        }
    }
}

pub(crate) struct SystemWatch {
    /// The unique name that owns `org.freedesktop.login1`. Signals from anyone else are
    /// ignored: any client may send a signal straight to this connection.
    login1_owner: Option<String>,
    /// The caller's session object, when it has one.
    session_path: Option<String>,
    /// What the last message asks of the inhibitor, done once the callback has returned.
    inhibitor_step: Option<InhibitorStep>,
    /// Whether the last message may have changed which session is the caller's.
    look_up_session: bool,
}

impl SystemWatch {
    fn event_for(&mut self, message: &Message) -> Option<SessionEvent> {
        let interface = message.interface.as_deref()?;
        let member = message.member.as_deref()?;
        let sender = message.sender.as_deref()?;
        if sender == BUS_NAME {
            if interface == BUS_INTERFACE && member == "NameOwnerChanged" {
                self.track_login1_owner(message);
            }
            return None;
        }
        if self.login1_owner.as_deref() != Some(sender) {
            return None;
        }
        let own_session = message.path.is_some() && message.path == self.session_path;
        let lock_state = |locked: bool| {
            if locked { SessionEvent::Locked } else { SessionEvent::Unlocked }
        };
        match (interface, member, message.signature.as_str()) {
            (MANAGER, "PrepareForSleep", "b") => {
                let starting = first_boolean(message)?;
                self.inhibitor_step = Some(InhibitorStep::for_prepare(starting));
                Some(if starting { SessionEvent::Suspending } else { SessionEvent::Resumed })
            }
            // `false` means a shutdown was cancelled.
            (MANAGER, "PrepareForShutdown", "b") => {
                let starting = first_boolean(message)?;
                self.inhibitor_step = Some(InhibitorStep::for_prepare(starting));
                starting.then_some(SessionEvent::Ending)
            }
            (MANAGER, "SessionNew", "so") => {
                self.look_up_session = true;
                None
            }
            (MANAGER, "SessionRemoved", "so") => {
                self.look_up_session = true;
                let mut body = message.body();
                body.string().ok()?;
                let path = body.object_path().ok()?;
                (Some(path) == self.session_path.as_deref()).then_some(SessionEvent::Ending)
            }
            (SESSION, "Lock", "") if own_session => Some(SessionEvent::Locked),
            (SESSION, "Unlock", "") if own_session => Some(SessionEvent::Unlocked),
            (PROPERTIES, "PropertiesChanged", "sa{sv}as") if own_session => {
                locked_hint(message).ok().flatten().map(lock_state)
            }
            _ => None,
        }
    }

    fn track_login1_owner(&mut self, message: &Message) {
        if message.signature != "sss" {
            return;
        }
        let mut body = message.body();
        let (Ok(name), Ok(_old_owner), Ok(new_owner)) =
            (body.string(), body.string(), body.string())
        else {
            return;
        };
        if name == LOGIN1 {
            self.login1_owner = Some(new_owner.to_owned()).filter(|owner| !owner.is_empty());
            // An inhibitor of the old logind means nothing to a new one.
            self.inhibitor_step =
                Some(InhibitorStep::for_login1_owner(self.login1_owner.as_deref()));
            self.look_up_session = self.login1_owner.is_some();
        }
    }
}

fn screen_saver_event(message: &Message) -> Option<SessionEvent> {
    let interface = message.interface.as_deref()?;
    if !SCREEN_SAVERS.contains(&interface)
        || message.member.as_deref() != Some("ActiveChanged")
        || message.signature != "b"
    {
        return None;
    }
    Some(if first_boolean(message)? { SessionEvent::Locked } else { SessionEvent::Unlocked })
}

fn first_boolean(message: &Message) -> Option<bool> {
    message.body().boolean().ok()
}

/// The new `LockedHint` from a session's `PropertiesChanged(sa{sv}as)`, if it is among the
/// changed properties.
fn locked_hint(message: &Message) -> io::Result<Option<bool>> {
    let mut body = message.body();
    if body.string()? != SESSION {
        return Ok(None);
    }
    let end = body.array_end(8)?;
    let mut hint = None;
    while body.position() < end {
        body.align(8)?;
        let name = body.string()?;
        let signature = body.signature()?;
        if name == "LockedHint" && signature == "b" {
            hint = Some(body.boolean()?);
        } else {
            body.skip(signature)?;
        }
    }
    if body.position() != end {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "(PropertiesChanged): expected properties ending at offset {end} | received: {}",
                body.position()
            ),
        ));
    }
    Ok(hint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus::{Endian, Outgoing, Writer, decode_message, encode};
    use crate::fake_bus::{
        self, FakeBus, FakeBusScript, LOGIN1_OWNER, SESSION_PATH, boolean, name_owner_changed,
        properties_changed, session_removed,
    };
    use crate::test_support::{drop_promptly, expect_events, expect_no_more_events, record_events};
    use SessionEvent::{Ending, Locked, Resumed, Suspending, Unlocked};

    const OTHER_SESSION_PATH: &str = "/org/freedesktop/login1/session/_33";

    fn incoming(
        endian: Endian,
        sender: &str,
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Message {
        decode_message(&encode(
            endian,
            &Outgoing {
                message_type: MessageType::Signal,
                serial: 9,
                path,
                interface,
                member,
                sender,
                signature,
                body,
                ..Outgoing::EMPTY
            },
        ))
        .unwrap()
    }

    fn from_logind(
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
    ) -> Message {
        incoming(Endian::Little, LOGIN1_OWNER, path, interface, member, signature, body)
    }

    fn system_watch() -> Watch {
        Watch::System(SystemWatch {
            login1_owner: Some(LOGIN1_OWNER.to_owned()),
            session_path: Some(SESSION_PATH.to_owned()),
            inhibitor_step: None,
            look_up_session: false,
        })
    }

    /// What the last message asks of the inhibitor, once.
    fn take_inhibitor_step(watch: &mut Watch) -> Option<InhibitorStep> {
        match watch {
            Watch::System(watch) => watch.inhibitor_step.take(),
            Watch::Session => None,
        }
    }

    fn system_event(message: &Message) -> Option<SessionEvent> {
        system_watch().event_for(message)
    }

    /// The event and the inhibitor step one message gives a fresh watch.
    fn system_event_and_step(message: &Message) -> (Option<SessionEvent>, Option<InhibitorStep>) {
        let mut watch = system_watch();
        let event = watch.event_for(message);
        (event, take_inhibitor_step(&mut watch))
    }

    #[test]
    fn power_signals_release_the_inhibitor_when_starting_and_take_it_when_ending() {
        let released = Some(InhibitorStep::Release(RELEASED));
        let take = Some(InhibitorStep::Take);
        let prepare =
            |member, starting| from_logind(LOGIN1_PATH, MANAGER, member, "b", &boolean(starting));
        let cases = [
            ("PrepareForSleep", true, Some(Suspending), released),
            ("PrepareForSleep", false, Some(Resumed), take),
            ("PrepareForShutdown", true, Some(Ending), released),
            ("PrepareForShutdown", false, None, take),
        ];
        for (member, starting, event, step) in cases {
            assert_eq!(
                system_event_and_step(&prepare(member, starting)),
                (event, step),
                "({member}({starting})): expected {event:?} and step {step:?}"
            );
        }
        let removed = from_logind(
            LOGIN1_PATH,
            MANAGER,
            "SessionRemoved",
            "so",
            &session_removed("32", SESSION_PATH),
        );
        assert_eq!(
            system_event_and_step(&removed),
            (Some(Ending), None),
            "(SessionRemoved): expected Ending with the inhibitor kept, as logind has no \
             inhibitor for a logout"
        );
        let forged = incoming(
            Endian::Little,
            ":1.99",
            LOGIN1_PATH,
            MANAGER,
            "PrepareForSleep",
            "b",
            &boolean(true),
        );
        assert_eq!(system_event_and_step(&forged), (None, None), "(forged sleep)");
    }

    #[test]
    fn prepare_for_sleep_reports_suspend_and_resume() {
        let sleep =
            |start| from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(start));
        assert_eq!(system_event(&sleep(true)), Some(Suspending));
        assert_eq!(system_event(&sleep(false)), Some(Resumed));
    }

    #[test]
    fn prepare_for_shutdown_reports_ending_only_when_starting() {
        let shutdown =
            |start| from_logind(LOGIN1_PATH, MANAGER, "PrepareForShutdown", "b", &boolean(start));
        assert_eq!(system_event(&shutdown(true)), Some(Ending));
        assert_eq!(system_event(&shutdown(false)), None);
    }

    #[test]
    fn session_removed_reports_ending_for_the_callers_session_only() {
        let removed = |path| {
            from_logind(LOGIN1_PATH, MANAGER, "SessionRemoved", "so", &session_removed("32", path))
        };
        assert_eq!(system_event(&removed(SESSION_PATH)), Some(Ending));
        assert_eq!(system_event(&removed(OTHER_SESSION_PATH)), None);
    }

    #[test]
    fn session_lock_and_unlock_count_for_the_callers_session_only() {
        assert_eq!(
            system_event(&from_logind(SESSION_PATH, SESSION, "Lock", "", &[])),
            Some(Locked)
        );
        assert_eq!(
            system_event(&from_logind(SESSION_PATH, SESSION, "Unlock", "", &[])),
            Some(Unlocked)
        );
        assert_eq!(system_event(&from_logind(OTHER_SESSION_PATH, SESSION, "Lock", "", &[])), None);
    }

    #[test]
    fn locked_hint_changes_report_lock_state() {
        let changed = |hint| {
            from_logind(
                SESSION_PATH,
                PROPERTIES,
                "PropertiesChanged",
                "sa{sv}as",
                &properties_changed(SESSION, hint),
            )
        };
        assert_eq!(system_event(&changed(Some(true))), Some(Locked));
        assert_eq!(system_event(&changed(Some(false))), Some(Unlocked));
        assert_eq!(system_event(&changed(None)), None, "(no LockedHint): expected no event");
        let other_interface = from_logind(
            SESSION_PATH,
            PROPERTIES,
            "PropertiesChanged",
            "sa{sv}as",
            &properties_changed("org.freedesktop.login1.User", Some(true)),
        );
        assert_eq!(system_event(&other_interface), None);
    }

    #[test]
    fn big_endian_signals_decode_the_same() {
        let big = |interface, member, signature, body: &[u8], path| {
            incoming(Endian::Big, LOGIN1_OWNER, path, interface, member, signature, body)
        };
        let mut sleep_body = Writer::new(Endian::Big);
        sleep_body.boolean(true);
        let sleep_body = sleep_body.into_bytes();
        assert_eq!(
            system_event(&big(MANAGER, "PrepareForSleep", "b", &sleep_body, LOGIN1_PATH)),
            Some(Suspending)
        );
        let hint = fake_bus::properties_changed_in(Endian::Big, SESSION, Some(true));
        assert_eq!(
            system_event(&big(PROPERTIES, "PropertiesChanged", "sa{sv}as", &hint, SESSION_PATH)),
            Some(Locked)
        );
    }

    #[test]
    fn wrong_signatures_and_malformed_bodies_are_ignored() {
        let mut number = Writer::new(Endian::Little);
        number.u32(1);
        let number = number.into_bytes();
        for message in [
            from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "u", &number),
            from_logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &{
                let mut two = Writer::new(Endian::Little);
                two.u32(2);
                two.into_bytes()
            }),
            from_logind(
                LOGIN1_PATH,
                MANAGER,
                "SessionRemoved",
                "ss",
                &session_removed("32", SESSION_PATH),
            ),
            from_logind(SESSION_PATH, SESSION, "Lock", "b", &boolean(true)),
            // A dict whose length runs past its entries.
            from_logind(SESSION_PATH, PROPERTIES, "PropertiesChanged", "sa{sv}as", &{
                let mut body = properties_changed(SESSION, Some(true));
                // After the interface string: length, text, NUL, then alignment to 4.
                let length_at = (4 + SESSION.len() + 1).next_multiple_of(4);
                body.get_mut(length_at..length_at + 4)
                    .unwrap()
                    .copy_from_slice(&u32::MAX.to_le_bytes());
                body
            }),
        ] {
            assert_eq!(system_event(&message), None, "({message:?}): expected no event");
        }
    }

    #[test]
    fn unknown_signals_and_method_calls_are_ignored() {
        let unknown =
            from_logind(LOGIN1_PATH, MANAGER, "UserNew", "uo", &session_removed("3", SESSION_PATH));
        assert_eq!(system_event(&unknown), None);
        let call = decode_message(&encode(
            Endian::Little,
            &Outgoing {
                path: LOGIN1_PATH,
                interface: MANAGER,
                member: "PrepareForSleep",
                sender: LOGIN1_OWNER,
                signature: "b",
                body: &boolean(true),
                ..Outgoing::EMPTY
            },
        ))
        .unwrap();
        assert_eq!(system_event(&call), None, "(method call): expected no event");
    }

    #[test]
    fn signals_from_anyone_but_logind_are_ignored() {
        let forged = incoming(
            Endian::Little,
            ":1.99",
            LOGIN1_PATH,
            MANAGER,
            "PrepareForSleep",
            "b",
            &boolean(true),
        );
        assert_eq!(system_event(&forged), None);
        let mut without_logind = Watch::System(SystemWatch {
            login1_owner: None,
            session_path: Some(SESSION_PATH.to_owned()),
            inhibitor_step: None,
            look_up_session: false,
        });
        let lock = from_logind(SESSION_PATH, SESSION, "Lock", "", &[]);
        assert_eq!(without_logind.event_for(&lock), None, "(no login1 owner): expected no event");
    }

    #[test]
    fn name_owner_changed_from_the_bus_moves_trust_to_the_new_logind() {
        let mut watch = system_watch();
        let lock_from =
            |sender| incoming(Endian::Little, sender, SESSION_PATH, SESSION, "Lock", "", &[]);
        let owner_changed = |sender, new_owner| {
            incoming(
                Endian::Little,
                sender,
                BUS_PATH,
                BUS_INTERFACE,
                "NameOwnerChanged",
                "sss",
                &name_owner_changed(LOGIN1, LOGIN1_OWNER, new_owner),
            )
        };
        // Only the bus itself may announce a new owner.
        assert_eq!(watch.event_for(&owner_changed(":1.99", ":1.99")), None);
        assert_eq!(take_inhibitor_step(&mut watch), None, "(forged owner): expected no step");
        assert_eq!(watch.event_for(&lock_from(":1.99")), None);

        assert_eq!(watch.event_for(&owner_changed(BUS_NAME, ":1.7")), None);
        assert_eq!(
            take_inhibitor_step(&mut watch),
            Some(InhibitorStep::Take),
            "(new logind): expected a new inhibitor"
        );
        assert_eq!(watch.event_for(&lock_from(LOGIN1_OWNER)), None);
        assert_eq!(watch.event_for(&lock_from(":1.7")), Some(Locked));

        assert_eq!(watch.event_for(&owner_changed(BUS_NAME, "")), None);
        assert_eq!(
            take_inhibitor_step(&mut watch),
            Some(InhibitorStep::Release(NO_LOGIND)),
            "(logind gone): expected the inhibitor released"
        );
        assert_eq!(watch.event_for(&lock_from(":1.7")), None, "(logind gone): expected no event");
    }

    #[test]
    fn screen_saver_active_changed_reports_lock_state() {
        let mut watch = Watch::Session;
        for interface in SCREEN_SAVERS {
            let active = |value| {
                incoming(
                    Endian::Little,
                    ":1.50",
                    "/org/gnome/ScreenSaver",
                    interface,
                    "ActiveChanged",
                    "b",
                    &boolean(value),
                )
            };
            assert_eq!(watch.event_for(&active(true)), Some(Locked), "({interface})");
            assert_eq!(watch.event_for(&active(false)), Some(Unlocked), "({interface})");
        }
        let other_member = incoming(
            Endian::Little,
            ":1.50",
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "WakeUpScreen",
            "",
            &[],
        );
        assert_eq!(watch.event_for(&other_member), None);
        let wrong_signature = incoming(
            Endian::Little,
            ":1.50",
            "/ScreenSaver",
            "org.freedesktop.ScreenSaver",
            "ActiveChanged",
            "s",
            &fake_bus::string("yes"),
        );
        assert_eq!(watch.event_for(&wrong_signature), None);
    }

    #[test]
    fn system_bus_address_comes_from_the_environment_or_the_default() {
        let default = BusCandidates::system(None);
        assert_eq!(
            default.addresses,
            [BusAddress::Path(PathBuf::from("/run/dbus/system_bus_socket"))]
        );
        let custom = BusCandidates::system(Some("unix:abstract=sys".into()));
        assert_eq!(custom.addresses, [BusAddress::Abstract(b"sys".to_vec())]);
        assert_eq!(custom.source, "DBUS_SYSTEM_BUS_ADDRESS=unix:abstract=sys");
    }

    #[test]
    fn session_bus_address_falls_back_to_the_runtime_directory() {
        let from_variable =
            BusCandidates::session(Some("unix:path=/run/user/1000/bus".into()), Some("/x".into()));
        assert_eq!(
            from_variable.addresses,
            [BusAddress::Path(PathBuf::from("/run/user/1000/bus"))]
        );

        let unusable_variable =
            BusCandidates::session(Some("tcp:host=x".into()), Some("/run/user/7".into()));
        assert_eq!(
            unusable_variable.addresses,
            [BusAddress::Path(PathBuf::from("/run/user/7/bus"))]
        );
        assert!(
            unusable_variable.source.contains("tcp:host=x"),
            "received: {}",
            unusable_variable.source
        );

        let nothing = BusCandidates::session(None, None);
        assert_eq!(nothing.addresses, []);
        assert_eq!(nothing.source, "DBUS_SESSION_BUS_ADDRESS and XDG_RUNTIME_DIR, both unset");
    }

    fn missing(bus: Bus) -> BusCandidates {
        BusCandidates {
            bus,
            addresses: vec![BusAddress::Path(PathBuf::from(format!(
                "/nonexistent/chaveiro-{bus}"
            )))],
            source: "the test".to_owned(),
        }
    }

    #[test]
    fn system_bus_signals_arrive_in_order() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let logind = |path, interface, member, signature, body: &[u8]| {
            bus.signal(LOGIN1_OWNER, path, interface, member, signature, body)
        };
        bus.emit(&logind(SESSION_PATH, SESSION, "Lock", "", &[]));
        // GNOME also sets LockedHint for the same lock, which locks again.
        bus.emit(&logind(
            SESSION_PATH,
            PROPERTIES,
            "PropertiesChanged",
            "sa{sv}as",
            &properties_changed(SESSION, Some(true)),
        ));
        bus.emit(&logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(true)));
        bus.emit(&logind(LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(false)));
        bus.emit(&logind(SESSION_PATH, SESSION, "Unlock", "", &[]));
        bus.emit(&logind(
            LOGIN1_PATH,
            MANAGER,
            "SessionRemoved",
            "so",
            &session_removed("32", SESSION_PATH),
        ));
        expect_events(&events, &[Locked, Locked, Suspending, Resumed, Unlocked, Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    fn prepare_for(bus: &FakeBus, member: &str, starting: bool) -> Vec<u8> {
        bus.signal(LOGIN1_OWNER, LOGIN1_PATH, MANAGER, member, "b", &boolean(starting))
    }

    /// Waits for the reader thread to record `expected`, which it does just after the fake
    /// has sent or seen closed the descriptor.
    fn expect_suspend_wait(monitor: &Monitor, expected: &SuspendWait, context: &str) {
        let deadline = std::time::Instant::now() + crate::test_support::PATIENCE;
        loop {
            let received = monitor.suspend_wait();
            if &received == expected {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "({context}): expected {expected:?} | received: {received:?}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// #222: logind waits for the lock. A delay inhibitor is held from the start, still
    /// held while the callback locks, released once it has returned, and taken again on
    /// resume.
    #[test]
    fn a_suspend_waits_for_the_callback_under_a_delay_inhibitor() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (entered, callback_entered) = std::sync::mpsc::channel();
        let (finish, finish_callback) = std::sync::mpsc::channel::<()>();
        let delivery = Delivery::new(move |event| {
            let _ = entered.send(event);
            if event == Suspending {
                // The lock is still running until the test says it is done.
                let _ = finish_callback.recv_timeout(crate::test_support::PATIENCE);
            }
        });
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        assert_eq!(
            bus.inhibitor_arguments(),
            [["sleep:shutdown", "chaveiro", INHIBIT_WHY, "delay"]],
            "(Inhibit at start): expected one delay inhibitor for sleep and shutdown"
        );
        bus.expect_inhibitors_held(&[true], "at start");
        assert_eq!(monitor.suspend_wait(), SuspendWait::Inhibitor);

        bus.emit(&prepare_for(&bus, "PrepareForSleep", true));
        assert_eq!(
            callback_entered.recv_timeout(crate::test_support::PATIENCE),
            Ok(Suspending),
            "(PrepareForSleep true): expected the callback to start"
        );
        assert_eq!(bus.inhibitors_held(), [true], "(callback still locking): expected it held");
        finish.send(()).unwrap();
        bus.expect_inhibitors_held(&[false], "after the suspend callback returned");

        bus.emit(&prepare_for(&bus, "PrepareForSleep", false));
        assert_eq!(callback_entered.recv_timeout(crate::test_support::PATIENCE), Ok(Resumed));
        bus.expect_inhibitors_held(&[false, true], "after resume");
        expect_suspend_wait(&monitor, &SuspendWait::Inhibitor, "after resume");
        let reader = monitor.suspend_wait_reader();
        drop_promptly(monitor);
        bus.expect_inhibitors_held(&[false, false], "after the monitor was dropped");
        assert_eq!(
            reader.get(),
            SuspendWait::Racing(STOPPED.to_owned()),
            "(reader after the monitor was dropped)"
        );
    }

    /// A shutdown waits for the lock the same way, and one cancelled gives the inhibitor
    /// back. A session's removal is a logout, which logind has no inhibitor for: the
    /// inhibitor stays, for the suspends after it.
    #[test]
    fn a_shutdown_waits_for_the_callback_and_a_cancelled_one_retakes_the_inhibitor() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.expect_inhibitors_held(&[true], "at start");

        bus.emit(&bus.signal(
            LOGIN1_OWNER,
            LOGIN1_PATH,
            MANAGER,
            "SessionRemoved",
            "so",
            &session_removed("32", SESSION_PATH),
        ));
        expect_events(&events, &[Ending]);
        bus.expect_inhibitors_held(&[true], "after the session was removed");

        bus.emit(&prepare_for(&bus, "PrepareForShutdown", true));
        bus.expect_inhibitors_held(&[false], "after PrepareForShutdown(true) was handled");
        assert_eq!(monitor.suspend_wait(), SuspendWait::Racing(RELEASED.to_owned()));
        bus.emit(&prepare_for(&bus, "PrepareForShutdown", false));
        bus.expect_inhibitors_held(&[false, true], "after the shutdown was cancelled");
        // Although the logout before it was an ending too: a login may have come in between.
        expect_events(&events, &[Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    /// Without an inhibitor the events still arrive; the monitor says why the lock may
    /// race the suspend.
    #[test]
    fn without_an_inhibitor_events_still_arrive_and_the_reason_is_kept() {
        let cases = [
            (
                "refused",
                FakeBusScript { grant_inhibitors: false, ..FakeBusScript::LOGIND },
                "no delay inhibitor from logind: (org.freedesktop.login1.Manager.Inhibit): \
                 expected a reply | received: org.freedesktop.DBus.Error.AccessDenied \
                 Permission denied",
            ),
            (
                "no descriptors",
                FakeBusScript { agree_unix_fds: false, ..FakeBusScript::LOGIND },
                "the system bus does not pass file descriptors",
            ),
            ("no logind", FakeBusScript { login1_owner: None, ..FakeBusScript::LOGIND }, NO_LOGIND),
        ];
        for (case, script, reason) in cases {
            let bus = FakeBus::start(script);
            let (delivery, events) = record_events();
            let monitor =
                Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
            assert_eq!(
                monitor.suspend_wait(),
                SuspendWait::Racing(reason.to_owned()),
                "({case}): expected the lock to race the suspend, and why"
            );
            assert_eq!(bus.inhibitors_held(), [], "({case}): expected no inhibitor");
            if script.login1_owner.is_some() {
                bus.emit(&prepare_for(&bus, "PrepareForSleep", true));
                expect_events(&events, &[Suspending]);
            }
            drop_promptly(monitor);
        }
    }

    #[test]
    fn a_logind_that_starts_later_gets_asked_for_an_inhibitor() {
        let bus = FakeBus::start(FakeBusScript { login1_owner: None, ..FakeBusScript::LOGIND });
        let (delivery, _events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        assert_eq!(monitor.suspend_wait(), SuspendWait::Racing(NO_LOGIND.to_owned()));
        bus.emit(&bus.signal(
            BUS_NAME,
            BUS_PATH,
            BUS_INTERFACE,
            "NameOwnerChanged",
            "sss",
            &name_owner_changed(LOGIN1, "", LOGIN1_OWNER),
        ));
        bus.expect_inhibitors_held(&[true], "after logind started");
        expect_suspend_wait(&monitor, &SuspendWait::Inhibitor, "after logind started");
        drop_promptly(monitor);
    }

    #[test]
    fn without_the_system_bus_the_lock_races_the_suspend() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, _events) = record_events();
        let monitor = Monitor::start_on(
            &[missing(Bus::System), bus.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        assert_eq!(monitor.suspend_wait(), SuspendWait::Racing(NO_SYSTEM_BUS.to_owned()));
        assert_eq!(bus.inhibitor_arguments(), Vec::<Vec<String>>::new(), "(session bus)");
        drop_promptly(monitor);
    }

    #[test]
    fn setup_authenticates_subscribes_and_looks_up_the_callers_session() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, _events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let calls = bus.calls();
        assert_eq!(calls.first().map(String::as_str), Some("AUTH EXTERNAL 31303030"));
        assert_eq!(calls.get(1).map(String::as_str), Some("NEGOTIATE_UNIX_FD"));
        assert_eq!(calls.get(2).map(String::as_str), Some("org.freedesktop.DBus.Hello()"));
        for expected in [
            "org.freedesktop.DBus.GetNameOwner(org.freedesktop.login1)",
            "org.freedesktop.login1.Manager.GetSession(auto)",
        ] {
            assert!(
                calls.iter().any(|call| call == expected),
                "expected {expected} | received: {calls:#?}"
            );
        }
        let session_rules = calls
            .iter()
            .filter(|call| {
                call.contains("AddMatch")
                    && call.contains(&format!("path_namespace='{SESSIONS_PATH}'"))
            })
            .count();
        assert_eq!(
            session_rules, 2,
            "(AddMatch): expected Session and PropertiesChanged rules | received: {calls:#?}"
        );
        drop_promptly(monitor);
    }

    #[test]
    fn outside_a_session_only_manager_signals_count() {
        let bus = FakeBus::start(FakeBusScript { session_path: None, ..FakeBusScript::LOGIND });
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        bus.emit(&bus.signal(
            LOGIN1_OWNER,
            LOGIN1_PATH,
            MANAGER,
            "PrepareForShutdown",
            "b",
            &boolean(true),
        ));
        expect_events(&events, &[Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn forged_signals_on_the_wire_are_ignored() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.emit(&bus.signal(
            ":1.99",
            LOGIN1_PATH,
            MANAGER,
            "PrepareForSleep",
            "b",
            &boolean(true),
        ));
        // Garbage that still frames correctly is skipped, not fatal.
        let mut garbled =
            bus.signal(LOGIN1_OWNER, LOGIN1_PATH, MANAGER, "PrepareForSleep", "b", &boolean(true));
        garbled[3] = 9;
        bus.emit(&garbled);
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn session_bus_alone_is_enough() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(
            &[missing(Bus::System), bus.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        let active = |interface, value| {
            bus.signal(
                ":1.50",
                "/org/gnome/ScreenSaver",
                interface,
                "ActiveChanged",
                "b",
                &boolean(value),
            )
        };
        bus.emit(&active("org.gnome.ScreenSaver", true));
        bus.emit(&active("org.freedesktop.ScreenSaver", true));
        bus.emit(&active("org.freedesktop.ScreenSaver", false));
        expect_events(&events, &[Locked, Locked, Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn both_buses_feed_one_filter() {
        let system = FakeBus::start(FakeBusScript::LOGIND);
        let session = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(
            &[system.candidates(Bus::System), session.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        let active = |value| {
            session.signal(
                ":1.50",
                "/org/gnome/ScreenSaver",
                "org.gnome.ScreenSaver",
                "ActiveChanged",
                "b",
                &boolean(value),
            )
        };
        system.emit(&system.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        session.emit(&active(true));
        session.emit(&active(false));
        expect_events(&events, &[Locked, Unlocked]);
        // The system bus reports the same unlock: one event, not two.
        system.emit(&system.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Unlock", "", &[]));
        system.emit(&prepare_for(&system, "PrepareForShutdown", true));
        expect_events(&events, &[Ending]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn no_reachable_bus_is_an_error_naming_every_address() {
        let (delivery, _events) = record_events();
        let error =
            Monitor::start_on(&[missing(Bus::System), missing(Bus::Session)], 1000, &delivery)
                .map(drop)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected, "received: {error}");
        let text = error.to_string();
        assert!(
            text.starts_with("(D-Bus): expected a reachable system or session bus"),
            "received: {text}"
        );
        for address in
            ["unix:path=/nonexistent/chaveiro-system", "unix:path=/nonexistent/chaveiro-session"]
        {
            assert!(text.contains(address), "expected {address} | received: {text}");
        }

        let unset = BusCandidates::session(None, None);
        let error = Monitor::start_on(&[unset], 1000, &delivery).map(drop).unwrap_err();
        assert!(error.to_string().contains("both unset"), "received: {error}");
    }

    #[test]
    fn rejected_authentication_is_reported() {
        let bus = FakeBus::start(FakeBusScript { accept_auth: false, ..FakeBusScript::LOGIND });
        let (delivery, _events) = record_events();
        let error = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery)
            .map(drop)
            .unwrap_err();
        assert!(
            error.to_string().contains("(D-Bus auth): expected OK <guid>"),
            "received: {error}"
        );
    }

    /// Regression: the reader ended when the bus hung up, so nothing locked from then on,
    /// and the status still said that a suspend waits for the lock.
    #[test]
    fn a_bus_that_hangs_up_is_reported_lost_and_connected_to_again() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.disconnect();
        let lost = SuspendWait::Racing(BUS_LOST.to_owned());
        expect_suspend_wait(&monitor, &lost, "after the bus hung up");
        assert_eq!(bus.inhibitors_held(), [false], "(bus lost): expected the inhibitor closed");

        expect_suspend_wait(&monitor, &SuspendWait::Inhibitor, "after the reader came back");
        bus.expect_inhibitors_held(&[false, true], "after the reader came back");
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        bus.emit(&prepare_for(&bus, "PrepareForSleep", true));
        expect_events(&events, &[Locked, Suspending]);
        drop_promptly(monitor);
    }

    #[test]
    fn the_session_bus_is_connected_to_again_without_touching_the_suspend_state() {
        let system = FakeBus::start(FakeBusScript::LOGIND);
        let session = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(
            &[system.candidates(Bus::System), session.candidates(Bus::Session)],
            1000,
            &delivery,
        )
        .unwrap();
        session.disconnect();
        session.expect_connections(2);
        assert_eq!(monitor.suspend_wait(), SuspendWait::Inhibitor, "(session bus lost)");
        session.emit(&session.signal(
            ":1.50",
            "/org/gnome/ScreenSaver",
            "org.gnome.ScreenSaver",
            "ActiveChanged",
            "b",
            &boolean(true),
        ));
        expect_events(&events, &[Locked]);
        drop_promptly(monitor);
    }

    /// Regression: a bus that was not there at the start was never tried again while the
    /// other one worked.
    #[test]
    fn a_bus_that_comes_after_the_start_is_connected_to() {
        let system = FakeBus::start(FakeBusScript::LOGIND);
        let session = FakeBus::start(FakeBusScript::LOGIND);
        let here = system.candidates(Bus::System);
        let [BusAddress::Path(socket)] = here.addresses.as_slice() else {
            panic!("(fake bus): expected one path | received: {:?}", here.addresses);
        };
        let late = env::temp_dir().join(format!("chaveiro-session-late-{}", std::process::id()));
        let _ = std::fs::remove_file(&late);
        let candidates =
            BusCandidates { addresses: vec![BusAddress::Path(late.clone())], ..here.clone() };
        let (delivery, events) = record_events();
        let monitor =
            Monitor::start_on(&[candidates, session.candidates(Bus::Session)], 1000, &delivery)
                .unwrap();
        assert_eq!(monitor.suspend_wait(), SuspendWait::Racing(NO_SYSTEM_BUS.to_owned()));

        std::os::unix::fs::symlink(socket, &late).unwrap();
        expect_suspend_wait(&monitor, &SuspendWait::Inhibitor, "after the system bus came");
        let _ = std::fs::remove_file(&late);
        system.emit(&system.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        drop_promptly(monitor);
    }

    /// The wait to connect again must not hold up the agent's stop.
    #[test]
    fn a_reader_waiting_to_connect_again_stops_at_once() {
        let stop = Arc::new(ReaderStop::default());
        assert!(!stop.stopped_within(Duration::ZERO), "(before stop): expected it running");
        let waiting = Arc::clone(&stop);
        let waiter = thread::spawn(move || waiting.stopped_within(Duration::from_secs(3600)));
        stop.stop();
        assert!(waiter.join().unwrap(), "(stop during the wait): expected it to end as stopped");
        let (socket, _peer) = UnixStream::pair().unwrap();
        assert!(
            stop.watch_socket(socket).is_err(),
            "(a connection made after stop): expected it refused | received: accepted"
        );

        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.disconnect();
        drop_promptly(monitor);
        expect_no_more_events(&events);
    }

    /// Regression: the session was looked up once, so an agent that runs before its user logs
    /// in never heard the `Lock` of the session of that login.
    #[test]
    fn a_login_after_the_start_is_watched_and_so_is_the_one_after_a_logout() {
        let bus = FakeBus::start(FakeBusScript { session_path: None, ..FakeBusScript::LOGIND });
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        let manager_signal = |member, id, path| {
            bus.signal(LOGIN1_OWNER, LOGIN1_PATH, MANAGER, member, "so", &session_removed(id, path))
        };
        let lock = |path| bus.signal(LOGIN1_OWNER, path, SESSION, "Lock", "", &[]);

        bus.set_session_path(Some(SESSION_PATH));
        bus.emit(&manager_signal("SessionNew", "32", SESSION_PATH));
        bus.emit(&lock(SESSION_PATH));
        expect_events(&events, &[Locked]);

        bus.set_session_path(None);
        bus.emit(&manager_signal("SessionRemoved", "32", SESSION_PATH));
        expect_events(&events, &[Ending]);

        bus.set_session_path(Some(OTHER_SESSION_PATH));
        bus.emit(&manager_signal("SessionNew", "33", OTHER_SESSION_PATH));
        bus.emit(&lock(OTHER_SESSION_PATH));
        bus.emit(&lock(SESSION_PATH));
        bus.emit(&prepare_for(&bus, "PrepareForSleep", true));
        // The Lock of the session that is gone is not among them.
        expect_events(&events, &[Locked, Suspending]);
        drop_promptly(monitor);
    }

    #[test]
    fn a_failed_lookup_keeps_the_session_watched_so_far() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let (delivery, events) = record_events();
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        bus.set_session_path(None);
        bus.emit(&bus.signal(
            LOGIN1_OWNER,
            LOGIN1_PATH,
            MANAGER,
            "SessionNew",
            "so",
            &session_removed("33", OTHER_SESSION_PATH),
        ));
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        expect_events(&events, &[Locked]);
        drop_promptly(monitor);
    }

    #[test]
    fn callback_may_drop_its_own_monitor() {
        let bus = FakeBus::start(FakeBusScript::LOGIND);
        let slot = Arc::new(Mutex::new(None::<Monitor>));
        let (dropped, dropped_in_callback) = std::sync::mpsc::channel();
        let callback_slot = Arc::clone(&slot);
        let delivery = Delivery::new(move |_| {
            drop(callback_slot.lock().unwrap().take());
            let _ = dropped.send(());
        });
        let monitor = Monitor::start_on(&[bus.candidates(Bus::System)], 1000, &delivery).unwrap();
        *slot.lock().unwrap() = Some(monitor);
        bus.emit(&bus.signal(LOGIN1_OWNER, SESSION_PATH, SESSION, "Lock", "", &[]));
        assert!(
            dropped_in_callback.recv_timeout(crate::test_support::PATIENCE).is_ok(),
            "(Drop in callback): expected the callback to finish | received: timeout"
        );
    }

    /// Needs a real system bus with logind, as on a systemd distribution or WSL with
    /// systemd enabled. Locks nothing; it subscribes, takes logind's delay inhibitor, and
    /// lets both go.
    #[test]
    #[ignore = "needs a running system bus with logind"]
    fn real_system_bus_accepts_the_subscriptions() {
        let (delivery, _events) = record_events();
        let system = BusCandidates::system(env::var_os("DBUS_SYSTEM_BUS_ADDRESS"));
        let address = system.addresses.first().unwrap();
        let stream = address.connect().unwrap();
        let mut connection = Connection::open(stream, effective_user_id(), SETUP_TIMEOUT).unwrap();
        let Watch::System(watch) = subscribe(&mut connection, Bus::System).unwrap() else {
            panic!("(subscribe): expected a system bus watch | received: a session bus watch");
        };
        assert!(
            watch.login1_owner.as_deref().is_some_and(|owner| owner.starts_with(':')),
            "(GetNameOwner): expected logind's unique name | received: {:?}",
            watch.login1_owner
        );
        // Outside a logind session (a `wsl.exe` shell) the lookup may fail.
        eprintln!(
            "(real logind): owner {:?}, session {:?}",
            watch.login1_owner,
            own_session(&mut connection)
        );
        drop(connection);

        let monitor = Monitor::start_on(&[system], effective_user_id(), &delivery).unwrap();
        // polkit lets any local user take a delay inhibitor by default.
        assert_eq!(
            monitor.suspend_wait(),
            SuspendWait::Inhibitor,
            "(real logind): expected a delay inhibitor"
        );
        drop_promptly(monitor);
        let public = crate::SessionMonitor::start(|_| {}).unwrap();
        assert_eq!(public.suspend_wait(), SuspendWait::Inhibitor, "(public monitor)");
        assert_eq!(public.suspend_wait_reader().get(), SuspendWait::Inhibitor, "(its reader)");
        drop_promptly(public);
    }
}
