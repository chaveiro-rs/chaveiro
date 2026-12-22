// SPDX-License-Identifier: MIT OR Apache-2.0

//! The callback, shared by every source of events, behind a filter that drops repeats.

// Without a backend nothing delivers; the code still has to compile there.
#![cfg_attr(not(any(target_os = "linux", target_os = "macos", windows)), allow(dead_code))]

#[cfg(any(test, windows, target_os = "macos"))]
use std::cell::RefCell;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Mutex, PoisonError};

use crate::SessionEvent;

type Callback = Box<dyn Fn(SessionEvent) + Send>;

#[cfg(any(test, windows, target_os = "macos"))]
thread_local! {
    /// The delivery of the monitor running on this thread, for the callbacks the system
    /// makes there: the Windows window procedure and the sources of the macOS run loop.
    static DELIVERY: RefCell<Option<Arc<Delivery>>> = const { RefCell::new(None) };
}

/// Installs, or with `None` removes, the delivery of this thread's monitor.
#[cfg(any(test, windows, target_os = "macos"))]
pub(crate) fn set_current_delivery(delivery: Option<Arc<Delivery>>) {
    DELIVERY.set(delivery);
}

/// The delivery for this thread's monitor, if one runs here. `None` too while the thread
/// is ending, rather than a panic in a system callback.
#[cfg(any(test, windows, target_os = "macos"))]
pub(crate) fn current_delivery() -> Option<Arc<Delivery>> {
    DELIVERY
        .try_with(|slot| slot.try_borrow().ok().and_then(|delivery| delivery.clone()))
        .ok()
        .flatten()
}

/// Hands events to the user's callback one at a time, in arrival order, without repeats.
pub(crate) struct Delivery {
    state: Mutex<DeliveryState>,
}

struct DeliveryState {
    filter: TransitionFilter,
    on_event: Callback,
}

impl Delivery {
    pub(crate) fn new(on_event: impl Fn(SessionEvent) + Send + 'static) -> Arc<Delivery> {
        Arc::new(Delivery {
            state: Mutex::new(DeliveryState {
                filter: TransitionFilter::default(),
                on_event: Box::new(on_event),
            }),
        })
    }

    /// Lets every [`SessionEvent::Locked`] and [`SessionEvent::Suspending`] through, repeats
    /// included; an extra relock costs nothing, while a dropped one leaves keys unlocked.
    /// macOS may send `kIOMessageSystemWillSleep` twice without a wake in between (an
    /// aborted sleep, a dark wake). Its screen lock and console sources share the lock
    /// state, and the screen unlock name has never been seen posted: a missed or forged
    /// unlock must not make the filter swallow the next lock from either source.
    #[cfg(any(test, target_os = "macos"))]
    pub(crate) fn admit_repeated_relocks(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.filter.repeat_relocks = true;
    }

    /// Runs the callback for `event` unless it repeats the current state. Returns once the
    /// callback has returned, which the Windows `WM_ENDSESSION` handler relies on.
    pub(crate) fn deliver(&self, event: SessionEvent) {
        // The lock is only poisoned by a panic outside the callback, which cannot leave the
        // filter half-updated, so carrying on is sound.
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.filter.admit(event) {
            return;
        }
        // A panic must neither unwind into a window procedure nor end a reader thread, which
        // would silently stop the events. The panic hook has already reported it.
        let _ = panic::catch_unwind(AssertUnwindSafe(|| (state.on_event)(event)));
    }
}

/// Tracks the lock and power state reported so far, to drop a second report of the same
/// transition from another source.
#[derive(Debug, Default)]
struct TransitionFilter {
    locked: Option<bool>,
    suspended: Option<bool>,
    last_admitted: Option<SessionEvent>,
    /// Admit a `Locked` or `Suspending` that repeats the current state too.
    repeat_relocks: bool,
}

impl TransitionFilter {
    fn admit(&mut self, event: SessionEvent) -> bool {
        let admitted = match event {
            SessionEvent::Locked => self.locked.replace(true) != Some(true) || self.repeat_relocks,
            SessionEvent::Unlocked => self.locked.replace(false) != Some(false),
            SessionEvent::Suspending => {
                self.suspended.replace(true) != Some(true) || self.repeat_relocks
            }
            SessionEvent::Resumed => self.suspended.replace(false) != Some(false),
            // A cancelled shutdown can be followed by a real one, so only back-to-back
            // reports collapse.
            SessionEvent::Ending => self.last_admitted != Some(SessionEvent::Ending),
        };
        if admitted {
            self.last_admitted = Some(event);
        }
        admitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::{Ending, Locked, Resumed, Suspending, Unlocked};
    use std::sync::mpsc;

    fn admitted(events: &[SessionEvent]) -> Vec<SessionEvent> {
        let mut filter = TransitionFilter::default();
        events.iter().copied().filter(|&event| filter.admit(event)).collect()
    }

    #[test]
    fn the_current_delivery_is_the_one_installed_on_this_thread() {
        assert!(current_delivery().is_none());
        let delivery = Delivery::new(|_| {});
        set_current_delivery(Some(Arc::clone(&delivery)));
        assert!(current_delivery().is_some_and(|current| Arc::ptr_eq(&current, &delivery)));
        let elsewhere = std::thread::spawn(|| current_delivery().is_none()).join().unwrap();
        assert!(elsewhere, "(other thread): expected no delivery | received: one");
        set_current_delivery(None);
        assert!(current_delivery().is_none());
    }

    #[test]
    fn repeated_lock_state_is_dropped() {
        assert_eq!(
            admitted(&[Locked, Locked, Unlocked, Unlocked, Locked]),
            [Locked, Unlocked, Locked]
        );
    }

    #[test]
    fn lock_state_survives_power_events_in_between() {
        // logind's LockedHint can arrive after the resume that followed the Lock signal.
        assert_eq!(admitted(&[Locked, Suspending, Resumed, Locked]), [Locked, Suspending, Resumed]);
    }

    #[test]
    fn repeated_power_state_is_dropped() {
        // Windows sends PBT_APMRESUMEAUTOMATIC and then PBT_APMRESUMESUSPEND for one resume.
        assert_eq!(
            admitted(&[Suspending, Suspending, Resumed, Resumed, Suspending]),
            [Suspending, Resumed, Suspending]
        );
    }

    #[test]
    fn repeated_relocks_are_admitted_when_asked_and_the_rest_still_filters() {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| sender.send(event).unwrap());
        delivery.admit_repeated_relocks();
        let sent = [Suspending, Suspending, Resumed, Resumed, Locked, Locked, Unlocked, Unlocked];
        for event in sent {
            delivery.deliver(event);
        }
        assert_eq!(
            receiver.try_iter().collect::<Vec<_>>(),
            [Suspending, Suspending, Resumed, Locked, Locked, Unlocked],
            "(admit_repeated_relocks, sent {sent:?}): expected every Suspending and Locked, \
             repeated Resumed and Unlocked dropped"
        );
    }

    #[test]
    fn first_report_of_either_state_is_admitted() {
        assert_eq!(admitted(&[Unlocked]), [Unlocked]);
        assert_eq!(admitted(&[Resumed]), [Resumed]);
    }

    #[test]
    fn only_back_to_back_endings_collapse() {
        assert_eq!(admitted(&[Ending, Ending, Locked, Ending]), [Ending, Locked, Ending]);
    }

    #[test]
    fn delivery_filters_and_survives_a_panicking_callback() {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| {
            sender.send(event).unwrap();
            if event == Suspending {
                panic!("callback panics on purpose");
            }
        });
        for event in [Locked, Locked, Suspending, Resumed] {
            delivery.deliver(event);
        }
        assert_eq!(receiver.try_iter().collect::<Vec<_>>(), [Locked, Suspending, Resumed]);
    }
}
