// SPDX-License-Identifier: GPL-3.0-or-later

//! [`EventHub`]: the daemon's side of `watch`. Each subscription is a control connection
//! that waits for events; the hub hands every event to all of them.
//!
//! The hub never waits for a subscriber. Each has a short queue, and one whose queue is
//! full is dropped: its connection closes, and the client reads the state again when it
//! subscribes again. A slow window cannot hold up a signature that unlocked a key.
//!
//! A client that stops reading cannot hold a thread either: a write that takes longer than
//! [`WRITE_TIMEOUT`] is interrupted and the subscription ends. And the last event,
//! [`Event::Stopping`], is given a moment to reach the subscribers before the daemon goes
//! (see [`EventHub::announce_stop`]).

use std::io;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_core::burst::ProcessIdentity;
use chaveiro_platform::ipc::Stream;
use chaveiro_proto::{ControlError, ErrorCode, Event, write_event};

/// Subscriptions served at once to clients other than the daemon's own window. Each
/// holds a control connection for as long as it lasts: the rest stay for requests.
pub(crate) const MAX_SUBSCRIBERS: usize = 4;

/// Subscriptions the daemon's own window may hold on top of those. It needs one; the
/// second covers the moment it subscribes again before the hub saw the first one end.
/// Counted for each window process, so a window being replaced does not take the new
/// one's places.
const MAX_WINDOW_SUBSCRIBERS: usize = 2;

/// Events a subscriber may have waiting before it is dropped. A change sends two or three
/// at most, so a client that is reading never comes near.
const QUEUE_LENGTH: usize = 16;

/// How often a subscription with nothing to send checks that its client is still there.
const HANG_UP_CHECK: Duration = Duration::from_secs(5);

/// How long writing one event line may take. A line is under a hundred bytes and goes into
/// the connection's buffer, so a write that is still blocked after this long is a client
/// that has stopped reading with the buffer full.
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);

/// How long, in all, the daemon waits for subscribers to write [`Event::Stopping`] before
/// it goes.
pub(crate) const STOPPING_FLUSH: Duration = Duration::from_millis(250);

/// One subscriber as the hub holds it.
#[derive(Debug)]
struct Subscriber {
    events: SyncSender<Event>,
    /// Dead once the [`Subscription`] is dropped, before any event shows it.
    alive: Weak<()>,
    /// The process of the daemon's window, when the subscriber is that window. Only the
    /// current window hears [`Event::Raise`]: one the daemon replaced keeps hearing
    /// nothing meant for the window until its subscription is dropped.
    window: Option<ProcessIdentity>,
}

/// The receiving end of a subscription. Dropping it ends the subscription.
#[derive(Debug)]
pub(crate) struct Subscription {
    events: Receiver<Event>,
    _alive: Arc<()>,
}

#[cfg(test)]
impl Subscription {
    /// The events waiting, without waiting for more.
    pub(crate) fn queued(&self) -> Vec<Event> {
        self.events.try_iter().collect()
    }

    /// The next event waiting, or why there is none: an ended subscription is
    /// [`mpsc::TryRecvError::Disconnected`].
    pub(crate) fn try_next(&self) -> Result<Event, mpsc::TryRecvError> {
        self.events.try_recv()
    }
}

/// What the hub keeps under its lock.
#[derive(Debug, Default)]
struct HubState {
    subscribers: Vec<Subscriber>,
    /// Set by [`EventHub::announce_stop`]: whoever subscribes later hears
    /// [`Event::Stopping`] first, and nothing else matters to it.
    stopping: bool,
    /// The last event meant for a window that had not subscribed yet: a window just
    /// started, or one that took over from a replaced window, hears it as it subscribes,
    /// so a `chaveiro gui` sent meanwhile still brings it up.
    undelivered: Option<(ProcessIdentity, Event)>,
}

impl HubState {
    /// Hands `event` to the subscribers `wanted` picks, and drops those of them that are
    /// gone or behind; returns whether one took it.
    fn hand_to(&mut self, event: &Event, wanted: impl Fn(&Subscriber) -> bool) -> bool {
        let mut delivered = false;
        self.subscribers.retain(|subscriber| {
            if !wanted(subscriber) {
                return true;
            }
            let sent = subscriber.events.try_send(event.clone()).is_ok();
            delivered |= sent;
            sent
        });
        delivered
    }
}

/// Hands every event to every subscriber.
#[derive(Debug, Default)]
pub(crate) struct EventHub {
    state: Mutex<HubState>,
    /// Signalled when the daemon's window subscribes; see [`EventHub::wait_for_window`].
    window_subscribed: Condvar,
}

/// The subscribers that were told [`Event::Stopping`], to wait for until they have
/// written it.
#[derive(Debug)]
pub(crate) struct StopAnnouncement {
    told: Vec<Weak<()>>,
}

impl StopAnnouncement {
    /// Waits until every subscriber told has ended its subscription, which it does right
    /// after writing [`Event::Stopping`], or until `patience` has passed in all. Returns
    /// how many were still writing.
    pub(crate) fn wait_until_written(self, patience: Duration) -> usize {
        let deadline = Instant::now() + patience;
        loop {
            let pending = self.told.iter().filter(|alive| alive.strong_count() > 0).count();
            if pending == 0 || Instant::now() >= deadline {
                return pending;
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl EventHub {
    /// A new subscription, for the daemon's own window when `window` names its process, or
    /// a refusal when [`MAX_SUBSCRIBERS`] are served already.
    pub(crate) fn subscribe(
        &self,
        window: Option<ProcessIdentity>,
    ) -> Result<Subscription, ControlError> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let HubState { subscribers, stopping, undelivered } = &mut *state;
        subscribers.retain(|subscriber| subscriber.alive.strong_count() > 0);
        // Counted apart, so that other clients cannot take the window's places.
        let (kind, limit) = if window.is_some() {
            ("subscriptions of the window", MAX_WINDOW_SUBSCRIBERS)
        } else {
            ("subscriptions", MAX_SUBSCRIBERS)
        };
        let held = subscribers.iter().filter(|subscriber| subscriber.window == window).count();
        if held >= limit {
            return Err(ControlError::new(
                ErrorCode::Failed,
                format!(
                    "(watch): expected at most {limit} {kind} at once | received: {}",
                    held + 1
                ),
            )
            .with_reason("too-many-watchers"));
        }
        let (events, receiver) = mpsc::sync_channel(QUEUE_LENGTH);
        let alive = Arc::new(());
        if *stopping {
            // The announcement is over: this one would otherwise wait for an event that
            // was published before it came. The queue is empty, so this cannot fail.
            let _ = events.try_send(Event::Stopping);
        } else if window.is_some()
            && let Some((_, event)) = undelivered.take_if(|(to, _)| Some(*to) == window)
        {
            let _ = events.try_send(event);
        }
        subscribers.push(Subscriber { events, alive: Arc::downgrade(&alive), window });
        if window.is_some() {
            self.window_subscribed.notify_all();
        }
        Ok(Subscription { events: receiver, _alive: alive })
    }

    /// Hands `event` to every subscriber, and drops the ones that are gone or behind.
    pub(crate) fn publish(&self, event: &Event) {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).hand_to(event, |_| true);
    }

    /// Hands `event` to the subscriptions of the daemon's window, the process `window`.
    /// A window that has not subscribed yet hears it as it does.
    pub(crate) fn publish_to_window(&self, event: &Event, window: ProcessIdentity) {
        // Under one lock: a window that subscribed between the two steps would find nothing
        // waiting, and the event would be kept behind it.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.hand_to(event, |subscriber| subscriber.window == Some(window)) {
            state.undelivered = Some((window, event.clone()));
        }
    }

    /// Ends every subscription of the window process `window`, which the daemon no longer
    /// takes for its window: its connections close, and a subscription it makes again is
    /// a client's. Returns the event still waiting for it, if any.
    pub(crate) fn drop_window(&self, window: ProcessIdentity) -> Option<Event> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.subscribers.retain(|subscriber| subscriber.window != Some(window));
        state.undelivered.take_if(|(to, _)| *to == window).map(|(_, event)| event)
    }

    /// Waits until the window process `window` has a subscription, at most `patience`.
    /// Returns whether it has.
    pub(crate) fn wait_for_window(&self, window: ProcessIdentity, patience: Duration) -> bool {
        let deadline = Instant::now() + patience;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let subscribed = state.subscribers.iter().any(|subscriber| {
                subscriber.window == Some(window) && subscriber.alive.strong_count() > 0
            });
            let left = deadline.saturating_duration_since(Instant::now());
            if subscribed || left.is_zero() {
                return subscribed;
            }
            state = self
                .window_subscribed
                .wait_timeout(state, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// How many subscribers the hub still holds: not the ones it dropped for being behind.
    #[cfg(test)]
    pub(crate) fn held(&self) -> usize {
        self.state.lock().unwrap_or_else(PoisonError::into_inner).subscribers.len()
    }

    /// Tells every subscriber that the daemon is stopping, without waiting, and returns
    /// what [`StopAnnouncement::wait_until_written`] waits on. The daemon calls it first
    /// and does its other clean-up while the subscribers write.
    ///
    /// A subscriber that subscribes from now on hears the event as its first.
    pub(crate) fn announce_stop(&self) -> StopAnnouncement {
        // Under one lock: a subscription made between the two steps would hear nothing.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.subscribers.retain(|subscriber| subscriber.events.try_send(Event::Stopping).is_ok());
        state.stopping = true;
        StopAnnouncement {
            told: state.subscribers.iter().map(|subscriber| subscriber.alive.clone()).collect(),
        }
    }
}

/// Where a subscription writes its events: the control connection, in the daemon.
pub(crate) trait EventSink {
    /// Writes one event line.
    fn send(&mut self, event: &Event) -> io::Result<()>;
    /// Whether the client closed its end.
    fn hung_up(&self) -> bool;
}

impl EventSink for Stream {
    fn send(&mut self, event: &Event) -> io::Result<()> {
        write_event(self, event)
    }

    fn hung_up(&self) -> bool {
        self.peer_has_hung_up()
    }
}

/// What the thread that watches the writes of one subscription is told.
#[derive(Debug, Clone, Copy)]
enum WritePhase {
    /// Waiting for an event.
    Idle,
    /// Inside a write that has to end by `deadline`.
    Writing { deadline: Instant },
    /// The subscription is over.
    Finished,
}

/// Shared between a subscription's loop and the thread that interrupts its blocked write.
struct WriteWatch {
    phase: Mutex<WritePhase>,
    changed: Condvar,
}

impl WriteWatch {
    fn set(&self, phase: WritePhase) {
        *self.phase.lock().unwrap_or_else(PoisonError::into_inner) = phase;
        self.changed.notify_all();
    }

    /// Calls `interrupt` once a write has lasted past its deadline, and returns; or
    /// returns when the subscription is finished. Runs on the watching thread.
    fn interrupt_late_write(&self, interrupt: &dyn Fn()) {
        let mut phase = self.phase.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match *phase {
                WritePhase::Finished => return,
                WritePhase::Idle => {
                    phase = self.changed.wait(phase).unwrap_or_else(PoisonError::into_inner);
                }
                WritePhase::Writing { deadline } => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        drop(phase);
                        interrupt();
                        return;
                    }
                    phase = self
                        .changed
                        .wait_timeout(phase, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        }
    }
}

/// Ends the watching thread when the subscription's loop does, however it ends.
struct FinishOnDrop<'a>(&'a WriteWatch);

impl Drop for FinishOnDrop<'_> {
    fn drop(&mut self) {
        self.0.set(WritePhase::Finished);
    }
}

/// Writes the events of `subscription` to `sink` until the client hangs up, a write
/// fails, the hub drops the subscription, or [`Event::Stopping`] has been written.
///
/// `interrupt` makes a write blocked in `sink` fail. It is called from another thread when
/// one write has taken longer than [`WRITE_TIMEOUT`]: the client has stopped reading, and
/// this thread would otherwise wait for it for good.
pub(crate) fn forward_events(
    subscription: &Subscription,
    sink: &mut dyn EventSink,
    interrupt: &(dyn Fn() + Sync),
) {
    forward_events_within(subscription, sink, interrupt, HANG_UP_CHECK, WRITE_TIMEOUT);
}

fn forward_events_within(
    subscription: &Subscription,
    sink: &mut dyn EventSink,
    interrupt: &(dyn Fn() + Sync),
    hang_up_check: Duration,
    write_timeout: Duration,
) {
    let watch = WriteWatch { phase: Mutex::new(WritePhase::Idle), changed: Condvar::new() };
    thread::scope(|scope| {
        let watching = thread::Builder::new()
            .name("event-write-watch".to_owned())
            .spawn_scoped(scope, || watch.interrupt_late_write(interrupt));
        // Without the thread a blocked write could not be ended: end the subscription
        // rather than risk holding this one for good.
        if watching.is_err() {
            return;
        }
        let _finish = FinishOnDrop(&watch);
        forward_loop(subscription, sink, &watch, hang_up_check, write_timeout);
    });
}

fn forward_loop(
    subscription: &Subscription,
    sink: &mut dyn EventSink,
    watch: &WriteWatch,
    hang_up_check: Duration,
    write_timeout: Duration,
) {
    loop {
        match subscription.events.recv_timeout(hang_up_check) {
            Ok(event) => {
                watch.set(WritePhase::Writing { deadline: Instant::now() + write_timeout });
                let written = sink.send(&event);
                watch.set(WritePhase::Idle);
                // Nothing follows the last event: the subscription ends, and the daemon
                // sees that it was written.
                if written.is_err() || event == Event::Stopping {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if sink.hung_up() {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::VaultChange;

    use super::*;

    /// An event sink that records what it was sent, and hangs up when told.
    #[derive(Default)]
    struct RecordingEventSink {
        sent: Vec<Event>,
        hung_up: bool,
        /// Fails every write after this many.
        fails_after: Option<usize>,
    }

    impl EventSink for RecordingEventSink {
        fn send(&mut self, event: &Event) -> io::Result<()> {
            if self.fails_after.is_some_and(|limit| self.sent.len() >= limit) {
                return Err(io::Error::from(io::ErrorKind::BrokenPipe));
            }
            self.sent.push(event.clone());
            Ok(())
        }

        fn hung_up(&self) -> bool {
            self.hung_up
        }
    }

    const LOCKED: Event = Event::Vault { change: VaultChange::Locked, vault: None };

    /// The daemon's window, and the one that replaces it.
    const A_WINDOW: ProcessIdentity = ProcessIdentity { pid: 4242, start_time: Some(77) };
    const NEXT_WINDOW: ProcessIdentity = ProcessIdentity { pid: 4343, start_time: Some(88) };

    #[test]
    fn every_subscriber_hears_every_event_in_order() {
        let hub = EventHub::default();
        let first = hub.subscribe(None).unwrap();
        let second = hub.subscribe(None).unwrap();
        hub.publish(&LOCKED);
        hub.publish(&Event::SshKeys);
        for subscription in [first, second] {
            let heard: Vec<Event> = subscription.events.try_iter().collect();
            assert_eq!(heard, [LOCKED, Event::SshKeys]);
        }
    }

    #[test]
    fn only_the_window_hears_what_is_meant_for_it() {
        let hub = EventHub::default();
        let window = hub.subscribe(Some(A_WINDOW)).unwrap();
        let other = hub.subscribe(None).unwrap();
        hub.publish_to_window(&Event::Raise, A_WINDOW);
        hub.publish(&Event::SshKeys);
        assert_eq!(window.events.try_iter().collect::<Vec<_>>(), [Event::Raise, Event::SshKeys]);
        assert_eq!(other.events.try_iter().collect::<Vec<_>>(), [Event::SshKeys]);
    }

    #[test]
    fn a_replaced_window_hears_nothing_meant_for_the_current_one_and_is_dropped() {
        let hub = EventHub::default();
        let replaced = hub.subscribe(Some(A_WINDOW)).unwrap();
        let current = hub.subscribe(Some(NEXT_WINDOW)).unwrap();

        hub.publish_to_window(&Event::Raise, NEXT_WINDOW);
        assert_eq!(current.queued(), [Event::Raise], "(current window)");
        assert_eq!(replaced.queued(), [], "(replaced window): expected no raise");

        assert_eq!(hub.drop_window(A_WINDOW), None, "(nothing waiting for it)");
        assert_eq!(
            replaced.events.try_recv(),
            Err(mpsc::TryRecvError::Disconnected),
            "(replaced window): expected its subscription ended"
        );
        hub.publish(&Event::SshKeys);
        assert_eq!(current.queued(), [Event::SshKeys], "(current window): expected it kept");
    }

    #[test]
    fn a_raise_for_a_window_not_subscribed_yet_reaches_it_as_it_subscribes() {
        let hub = EventHub::default();
        let replaced = hub.subscribe(Some(A_WINDOW)).unwrap();
        hub.publish_to_window(&Event::Raise, NEXT_WINDOW);
        let client = hub.subscribe(None).unwrap();
        assert_eq!(client.queued(), [], "(client): expected no raise");
        assert_eq!(replaced.queued(), [], "(replaced window): expected no raise");

        let current = hub.subscribe(Some(NEXT_WINDOW)).unwrap();
        assert_eq!(current.queued(), [Event::Raise], "(new window's first subscription)");
        let again = hub.subscribe(Some(NEXT_WINDOW)).unwrap();
        assert_eq!(again.queued(), [], "(second subscription): expected the raise once");
    }

    #[test]
    fn the_raise_waiting_for_a_window_that_never_came_is_handed_back() {
        let hub = EventHub::default();
        hub.publish_to_window(&Event::Raise, NEXT_WINDOW);
        assert_eq!(hub.drop_window(NEXT_WINDOW), Some(Event::Raise));
        assert_eq!(hub.drop_window(NEXT_WINDOW), None, "(taken): expected it gone");
    }

    #[test]
    fn waiting_for_a_window_ends_when_it_subscribes_or_after_the_patience() {
        let hub = EventHub::default();
        let started = Instant::now();
        assert!(!hub.wait_for_window(NEXT_WINDOW, Duration::from_millis(50)), "(no window)");
        assert!(started.elapsed() >= Duration::from_millis(50), "(no window): expected the wait");
        let _other = hub.subscribe(Some(A_WINDOW)).unwrap();
        assert!(!hub.wait_for_window(NEXT_WINDOW, Duration::ZERO), "(another window's)");

        thread::scope(|scope| {
            let subscriber = scope.spawn(|| {
                thread::sleep(Duration::from_millis(20));
                hub.subscribe(Some(NEXT_WINDOW)).unwrap()
            });
            assert!(
                hub.wait_for_window(NEXT_WINDOW, Duration::from_secs(30)),
                "(window subscribed meanwhile): expected the wait to end"
            );
            drop(subscriber.join());
        });
    }

    #[test]
    fn each_window_process_has_places_of_its_own() {
        let hub = EventHub::default();
        let _replaced: Vec<Subscription> =
            (0..MAX_WINDOW_SUBSCRIBERS).map(|_| hub.subscribe(Some(A_WINDOW)).unwrap()).collect();
        assert!(
            hub.subscribe(Some(NEXT_WINDOW)).is_ok(),
            "(new window while the old one holds its places): expected a place"
        );
    }

    #[test]
    fn a_subscriber_that_falls_behind_is_dropped_and_the_others_kept() {
        let hub = EventHub::default();
        let behind = hub.subscribe(None).unwrap();
        let reading = hub.subscribe(None).unwrap();
        for _ in 0..=QUEUE_LENGTH {
            hub.publish(&Event::SshKeys);
            assert_eq!(reading.events.try_recv(), Ok(Event::SshKeys), "(subscriber that reads)");
        }
        let queued = behind.events.try_iter().count();
        assert_eq!(queued, QUEUE_LENGTH, "(subscriber behind): expected a full queue only");
        assert_eq!(
            behind.events.try_recv(),
            Err(mpsc::TryRecvError::Disconnected),
            "(subscriber behind): expected it dropped"
        );
    }

    #[test]
    fn subscriptions_are_capped_and_a_closed_one_frees_its_place() {
        let hub = EventHub::default();
        let mut held: Vec<Subscription> =
            (0..MAX_SUBSCRIBERS).map(|_| hub.subscribe(None).unwrap()).collect();
        let refused = hub.subscribe(None).unwrap_err();
        assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"));
        assert!(
            refused.message.ends_with(&format!("received: {}", MAX_SUBSCRIBERS + 1)),
            "received: {refused}"
        );
        drop(held.pop());
        assert!(hub.subscribe(None).is_ok(), "(after one closed): expected a place");
    }

    #[test]
    fn other_clients_cannot_take_the_windows_places() {
        let hub = EventHub::default();
        let _others: Vec<Subscription> =
            (0..MAX_SUBSCRIBERS).map(|_| hub.subscribe(None).unwrap()).collect();
        let _window: Vec<Subscription> = (0..MAX_WINDOW_SUBSCRIBERS)
            .map(|_| {
                hub.subscribe(Some(A_WINDOW))
                    .expect("(window, hub full of others): expected a place")
            })
            .collect();
        let refused = hub.subscribe(Some(A_WINDOW)).unwrap_err();
        assert_eq!(refused.reason.as_deref(), Some("too-many-watchers"));
        assert_eq!(
            refused.message,
            format!(
                "(watch): expected at most {MAX_WINDOW_SUBSCRIBERS} subscriptions of the window \
                 at once | received: {}",
                MAX_WINDOW_SUBSCRIBERS + 1
            )
        );
    }

    #[test]
    fn forwarding_ends_when_the_client_hangs_up_a_write_fails_or_the_hub_drops_it() {
        let hub = EventHub::default();
        let subscription = hub.subscribe(None).unwrap();
        hub.publish(&LOCKED);
        let mut sink = RecordingEventSink { hung_up: true, ..RecordingEventSink::default() };
        forward_events_checking_every(&subscription, &mut sink, Duration::from_millis(1));
        assert_eq!(sink.sent, [LOCKED], "(hung up): expected what was queued, then the end");

        let subscription = hub.subscribe(None).unwrap();
        hub.publish(&Event::SshKeys);
        hub.publish(&Event::Reloaded);
        let mut sink = RecordingEventSink { fails_after: Some(1), ..RecordingEventSink::default() };
        forward_events_checking_every(&subscription, &mut sink, Duration::from_secs(60));
        assert_eq!(sink.sent, [Event::SshKeys], "(write failed): expected the end");

        let subscription = hub.subscribe(None).unwrap();
        drop(hub);
        let mut sink = RecordingEventSink::default();
        forward_events_checking_every(&subscription, &mut sink, Duration::from_secs(60));
        assert!(sink.sent.is_empty(), "(hub gone): expected the end at once");
    }

    #[test]
    fn forwarding_ends_once_stopping_is_written() {
        let hub = EventHub::default();
        let subscription = hub.subscribe(None).unwrap();
        let _announcement = hub.announce_stop();
        hub.publish(&Event::SshKeys);
        let mut sink = RecordingEventSink::default();
        forward_events_checking_every(&subscription, &mut sink, Duration::from_secs(60));
        assert_eq!(sink.sent, [Event::Stopping], "(after stopping): expected nothing more");
    }

    /// A sink whose write blocks until it is let go, as a write to a client that stopped
    /// reading does until the connection is interrupted.
    #[derive(Clone, Default)]
    struct BlockedEventSink {
        let_go: Arc<(Mutex<bool>, Condvar)>,
        entered: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl BlockedEventSink {
        /// What interrupting the connection does: the blocked write fails.
        fn let_go(&self) {
            *self.let_go.0.lock().unwrap() = true;
            self.let_go.1.notify_all();
        }
    }

    impl EventSink for BlockedEventSink {
        fn send(&mut self, _: &Event) -> io::Result<()> {
            self.entered.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut released = self.let_go.0.lock().unwrap();
            while !*released {
                released = self.let_go.1.wait(released).unwrap();
            }
            Err(io::Error::from(io::ErrorKind::ConnectionAborted))
        }

        fn hung_up(&self) -> bool {
            false
        }
    }

    #[test]
    fn a_write_that_never_returns_is_interrupted_after_the_timeout() {
        let hub = EventHub::default();
        let subscription = hub.subscribe(None).unwrap();
        hub.publish(&Event::SshKeys);
        let mut sink = BlockedEventSink::default();
        let interrupter = sink.clone();
        let interrupts = std::sync::atomic::AtomicUsize::new(0);
        let started = Instant::now();
        forward_events_within(
            &subscription,
            &mut sink,
            &|| {
                interrupts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                interrupter.let_go();
            },
            Duration::from_secs(60),
            Duration::from_millis(100),
        );
        let took = started.elapsed();
        assert_eq!(
            interrupts.into_inner(),
            1,
            "(blocked write): expected one interrupt after 100 ms"
        );
        assert!(
            took >= Duration::from_millis(100) && took < Duration::from_secs(5),
            "(blocked write): expected the end after 100 ms and well under 5 s | received: {took:?}"
        );
    }

    #[test]
    fn a_write_that_finishes_in_time_is_not_interrupted() {
        /// Takes a while to write each event, but less than the timeout.
        struct SlowEventSink(Vec<Event>);
        impl EventSink for SlowEventSink {
            fn send(&mut self, event: &Event) -> io::Result<()> {
                thread::sleep(Duration::from_millis(30));
                self.0.push(event.clone());
                Ok(())
            }
            fn hung_up(&self) -> bool {
                true
            }
        }

        let hub = EventHub::default();
        let subscription = hub.subscribe(None).unwrap();
        for _ in 0..3 {
            hub.publish(&Event::SshKeys);
        }
        let mut sink = SlowEventSink(Vec::new());
        let interrupts = std::sync::atomic::AtomicUsize::new(0);
        forward_events_within(
            &subscription,
            &mut sink,
            &|| {
                interrupts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            },
            Duration::from_millis(1),
            Duration::from_secs(5),
        );
        assert_eq!(sink.0.len(), 3, "(slow writes): expected all three events written");
        assert_eq!(interrupts.into_inner(), 0, "(slow writes): expected no interrupt");
    }

    #[test]
    fn the_wait_for_stopping_is_shared_by_all_subscribers_not_paid_by_each() {
        let hub = EventHub::default();
        let sinks: Vec<BlockedEventSink> =
            (0..MAX_SUBSCRIBERS).map(|_| BlockedEventSink::default()).collect();
        thread::scope(|scope| {
            for sink in &sinks {
                let subscription = hub.subscribe(None).unwrap();
                let (mut sink, release) = (sink.clone(), sink.clone());
                // The interrupt is what lets a blocked write go: here it never comes
                // inside the wait, so every subscriber is still writing when it ends.
                scope.spawn(move || {
                    forward_events_within(
                        &subscription,
                        &mut sink,
                        &|| release.let_go(),
                        Duration::from_secs(60),
                        Duration::from_secs(30),
                    );
                });
            }
            let announcement = hub.announce_stop();
            let patience = Duration::from_millis(100);
            let started = Instant::now();
            let unwritten = announcement.wait_until_written(patience);
            let took = started.elapsed();
            assert_eq!(unwritten, MAX_SUBSCRIBERS, "(blocked subscribers): expected all unwritten");
            assert!(
                took >= patience && took < patience * 3,
                "(wait): expected about {patience:?} in all, not per subscriber | received: {took:?}"
            );
            for sink in &sinks {
                sink.let_go();
            }
        });
    }

    #[test]
    fn the_wait_for_stopping_ends_as_soon_as_every_subscriber_has_written_it() {
        let hub = EventHub::default();
        let subscriptions: Vec<Subscription> =
            (0..MAX_SUBSCRIBERS).map(|_| hub.subscribe(None).unwrap()).collect();
        let announcement = hub.announce_stop();
        thread::scope(|scope| {
            for subscription in subscriptions {
                scope.spawn(move || {
                    let mut sink = RecordingEventSink::default();
                    forward_events_checking_every(
                        &subscription,
                        &mut sink,
                        Duration::from_secs(60),
                    );
                    assert_eq!(sink.sent, [Event::Stopping]);
                });
            }
            let unwritten = announcement.wait_until_written(Duration::from_secs(30));
            assert_eq!(unwritten, 0, "(subscribers that read): expected none left to wait for");
        });
    }

    #[test]
    fn a_subscriber_that_arrives_after_the_announcement_hears_stopping() {
        let hub = EventHub::default();
        let _announcement = hub.announce_stop();
        let late = hub.subscribe(None).unwrap();
        assert_eq!(late.queued(), [Event::Stopping], "(late subscriber): expected Stopping");
    }

    /// Forwards with no way to interrupt and no practical write timeout.
    fn forward_events_checking_every(
        subscription: &Subscription,
        sink: &mut dyn EventSink,
        hang_up_check: Duration,
    ) {
        forward_events_within(subscription, sink, &|| {}, hang_up_check, Duration::from_secs(600));
    }
}
