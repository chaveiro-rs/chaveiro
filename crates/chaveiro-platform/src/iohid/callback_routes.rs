// SPDX-License-Identifier: GPL-3.0-or-later

//! From the context IOKit hands a callback to the queue of the device it is about.
//!
//! IOKit may call a callback after the program has asked to take it off. `IOHIDDevice` keeps
//! its callbacks in a set that compares them by context and hashes them by all their bytes
//! (`IOHIDDevice.c` of Apple's IOKitUser). Taking one off looks up an entry with the same
//! context and no function, which hashes differently, so the one to remove may not be found.
//! It then stays until the device is released, which may be much later, as the manager and a
//! write that hangs hold the device too. A pointer as the context would by then point to
//! freed memory.
//!
//! So the context is a number, never used twice, and this table of the run loop thread says
//! which queue it stands for. A number that is not in it is a callback that came late, and is
//! ignored.

use std::cell::RefCell;
use std::collections::HashMap;
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::report_queue::ReportQueue;

thread_local! {
    /// The routes made on this thread, by context.
    static ROUTES: RefCell<HashMap<usize, Arc<ReportQueue>>> = RefCell::default();
}

/// A new queue and the context that leads a callback to it, for as long as this lives. Made
/// and dropped on the run loop thread, where the callbacks run.
pub struct CallbackRoute {
    context: usize,
    queue: Arc<ReportQueue>,
    /// The table is the thread's, so this stays on it.
    _not_send: PhantomData<*const ()>,
}

impl CallbackRoute {
    /// A route to a new, empty queue.
    #[must_use]
    pub fn new() -> Self {
        static NEXT_CONTEXT: AtomicUsize = AtomicUsize::new(1);
        let context = NEXT_CONTEXT.fetch_add(1, Ordering::Relaxed);
        let queue = Arc::new(ReportQueue::new());
        ROUTES.with_borrow_mut(|routes| routes.insert(context, Arc::clone(&queue)));
        Self { context, queue, _not_send: PhantomData }
    }

    /// What to register the callbacks with.
    #[must_use]
    pub fn context(&self) -> usize {
        self.context
    }

    /// The queue the callbacks fill.
    #[must_use]
    pub fn queue(&self) -> &Arc<ReportQueue> {
        &self.queue
    }
}

impl Default for CallbackRoute {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CallbackRoute {
    fn drop(&mut self) {
        // The table may be gone already when the thread ends, and the route with it.
        let _ = ROUTES.try_with(|routes| routes.borrow_mut().remove(&self.context));
    }
}

/// The queue `context` leads to on this thread, or `None` for a callback of a route that is
/// gone.
#[must_use]
pub fn queue_of(context: usize) -> Option<Arc<ReportQueue>> {
    ROUTES.try_with(|routes| routes.borrow().get(&context).map(Arc::clone)).ok().flatten()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::super::report_queue::{Closed, frame_input_report};
    use super::*;

    /// A device that never forgets a callback, as `IOHIDDevice` does not.
    #[derive(Default)]
    struct FakeDevice {
        contexts: Vec<usize>,
    }

    impl FakeDevice {
        fn attach(&mut self) -> CallbackRoute {
            let route = CallbackRoute::new();
            self.contexts.push(route.context());
            route
        }

        /// Calls every callback ever registered, and returns how many found a queue.
        fn report(&self, byte: u8) -> usize {
            let queues = self.contexts.iter().filter_map(|context| queue_of(*context));
            queues.filter(|queue| queue.push(frame_input_report(&[byte; 64]))).count()
        }
    }

    /// Regression: the context was a pointer to the queue, and the callbacks of an attachment
    /// that was taken down still read it.
    #[test]
    fn a_callback_of_an_attachment_that_is_gone_reaches_nothing() {
        let mut device = FakeDevice::default();
        let first = device.attach();
        let old_queue = Arc::clone(first.queue());
        assert_eq!(device.report(1), 1, "(attached): expected its callback to find the queue");
        drop(first);
        assert_eq!(device.report(2), 0, "(taken down): expected the late callback ignored");

        let second = device.attach();
        assert_eq!(device.report(3), 1, "(attached again): expected the new queue alone");
        let read = |queue: &ReportQueue| queue.pop(Duration::ZERO).unwrap().map(|report| report[0]);
        assert_eq!(read(&old_queue), Some(1));
        assert_eq!(read(&old_queue), None, "(old queue): expected no later report");
        assert_eq!(read(second.queue()), Some(3));
    }

    #[test]
    fn a_context_is_never_null_or_used_twice() {
        let first = CallbackRoute::new().context();
        let second = CallbackRoute::new().context();
        assert_ne!(first, 0);
        assert_ne!(first, second, "(contexts of two routes, one after the other)");
    }

    #[test]
    fn a_queue_is_found_on_the_thread_of_its_route_alone() {
        let route = CallbackRoute::new();
        let context = route.context();
        queue_of(context).unwrap().close(Closed::Unplugged);
        assert!(route.queue().is_closed(), "(queue found): expected the route's own");
        let elsewhere = std::thread::spawn(move || queue_of(context).is_some()).join().unwrap();
        assert!(!elsewhere, "(another thread): expected no queue | received: one");
    }
}
