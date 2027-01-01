// SPDX-License-Identifier: MIT OR Apache-2.0

//! The callback, shared by every source of events, behind a filter that drops repeated
//! unlocks and resumes.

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

/// Hands events to the user's callback one at a time, in arrival order, through
/// the [`TransitionFilter`].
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

    /// Runs the callback for `event` unless the filter drops it. Returns once the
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
/// unlock or resume from another source.
///
/// Every [`SessionEvent::Locked`], [`SessionEvent::Suspending`] and [`SessionEvent::Ending`]
/// passes: an extra relock costs nothing, while a dropped one leaves keys unlocked. What came
/// in between may never be reported (the login after a logout, a cancelled shutdown, the
/// unlock after logind's `Lock` with a screen locker that sets no `LockedHint`, the unlock on
/// macOS, whose name has never been seen posted) or may be forged, and macOS may announce a
/// sleep twice without a wake in between (an aborted sleep, a dark wake).
#[derive(Debug, Default)]
struct TransitionFilter {
    locked: Option<bool>,
    suspended: Option<bool>,
}

impl TransitionFilter {
    fn admit(&mut self, event: SessionEvent) -> bool {
        match event {
            SessionEvent::Locked => {
                self.locked = Some(true);
                true
            }
            SessionEvent::Unlocked => self.locked.replace(false) != Some(false),
            SessionEvent::Suspending => {
                self.suspended = Some(true);
                true
            }
            SessionEvent::Resumed => self.suspended.replace(false) != Some(false),
            SessionEvent::Ending => true,
        }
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

    /// Regression: a second lock with no unlock reported in between was dropped as a repeat,
    /// and the keys stayed unlocked.
    #[test]
    fn every_lock_is_admitted_and_a_repeated_unlock_is_dropped() {
        assert_eq!(
            admitted(&[Locked, Locked, Unlocked, Unlocked, Locked]),
            [Locked, Locked, Unlocked, Locked]
        );
        assert_eq!(
            admitted(&[Locked, Suspending, Resumed, Locked]),
            [Locked, Suspending, Resumed, Locked]
        );
    }

    #[test]
    fn every_suspend_is_admitted_and_a_repeated_resume_is_dropped() {
        // Windows sends PBT_APMRESUMEAUTOMATIC and then PBT_APMRESUMESUSPEND for one resume.
        assert_eq!(
            admitted(&[Suspending, Suspending, Resumed, Resumed, Suspending]),
            [Suspending, Suspending, Resumed, Suspending]
        );
    }

    #[test]
    fn first_report_of_either_state_is_admitted() {
        assert_eq!(admitted(&[Unlocked]), [Unlocked]);
        assert_eq!(admitted(&[Resumed]), [Resumed]);
    }

    /// Regression: an ending right after another was dropped, so a logout after a new login,
    /// or a shutdown after a cancelled one, left what was unlocked in between unlocked.
    #[test]
    fn every_ending_is_admitted() {
        assert_eq!(admitted(&[Ending, Ending, Locked, Ending]), [Ending, Ending, Locked, Ending]);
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
        for event in [Locked, Suspending, Resumed, Resumed] {
            delivery.deliver(event);
        }
        assert_eq!(receiver.try_iter().collect::<Vec<_>>(), [Locked, Suspending, Resumed]);
    }
}
