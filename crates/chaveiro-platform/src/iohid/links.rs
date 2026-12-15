// SPDX-License-Identifier: GPL-3.0-or-later

//! The devices the run loop thread has attached its callbacks to, and the rule that decides
//! when an attachment is made, kept and torn down.
//!
//! An attachment is what IOKit holds a pointer to: the callbacks are registered with its
//! address, and the buffer IOKit writes input reports into belongs to it. Taking it down
//! (unregistering the callbacks, releasing the device, freeing the buffer) must happen on
//! the run loop thread, where the callbacks run, or a callback in flight could read what
//! was just freed. So the attachments live in [`Links`], which only that thread holds, and
//! what a caller gets is the [`ReportQueue`] alone: dropping it frees a queue and touches
//! nothing of IOKit, on whatever thread that is.
//!
//! The IOKit calls are the system's; this is the part that does not need them, so that the
//! rule is tested on every system with a fake attachment.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use super::DeviceId;
use super::report_queue::{Closed, ReportQueue};

/// What the run loop thread keeps for an attached device. Dropping one is the teardown, so
/// it is made and dropped on the run loop thread only; hold none in a type that is `Send`.
pub trait Attachment {
    /// The queue the device's input reports go to, which callers read from.
    fn queue(&self) -> &Arc<ReportQueue>;
}

/// The attachments of the devices that were opened, by ID.
pub struct Links<A> {
    attached: RefCell<HashMap<DeviceId, A>>,
}

impl<A> Default for Links<A> {
    fn default() -> Self {
        Self { attached: RefCell::default() }
    }
}

impl<A: Attachment> Links<A> {
    /// No attachments.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The queue of the device `id`, which is plugged in: attached with `attach` the first
    /// time, kept after, with the reports of an earlier exchange forgotten.
    ///
    /// A queue that was closed while the device is still listed (a callback that reported a
    /// failure, or a removal the list has not caught up with) would make every later open
    /// fail until the key is plugged in again, so that attachment is torn down and the
    /// device is attached anew. Callers that hold the old queue still read its error.
    pub fn open(&self, id: DeviceId, attach: impl FnOnce() -> A) -> Arc<ReportQueue> {
        let mut attached = self.attached.borrow_mut();
        if attached.get(&id).is_some_and(|link| link.queue().is_closed()) {
            attached.remove(&id);
        }
        let link = attached.entry(id).or_insert_with(attach);
        let queue = Arc::clone(link.queue());
        queue.discard_waiting();
        queue
    }

    /// Tears down the attachments of devices that are not listed any more: IOKit calls
    /// nothing for them. Their queues are closed as unplugged first, so a read that still
    /// waits on one ends with the error that says so.
    pub fn forget_unlisted(&self, listed: &[DeviceId]) {
        self.attached.borrow_mut().retain(|id, link| {
            let keep = listed.contains(id);
            if !keep {
                link.queue().close(Closed::Unplugged);
            }
            keep
        });
    }

    /// Runs `use_link` on the attachment of `id`, if there is one.
    pub fn with<R>(&self, id: DeviceId, use_link: impl FnOnce(&A) -> R) -> Option<R> {
        self.attached.borrow().get(&id).map(use_link)
    }

    /// How many devices are attached.
    #[must_use]
    pub fn len(&self) -> usize {
        self.attached.borrow().len()
    }

    /// Whether no device is attached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attached.borrow().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{self, Sender};
    use std::sync::{Mutex, PoisonError};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use super::super::report_queue::{InputEntry, frame_input_report};
    use super::*;

    const LOOP_THREAD: &str = "fake-iohid-loop";
    const SOON: Duration = Duration::from_millis(20);

    /// What a [`FakeAttachment`] says about its life, shared with the test.
    #[derive(Debug, Default)]
    struct Journal {
        attached: Mutex<Vec<u32>>,
        torn_down: Mutex<Vec<(u32, Option<String>)>>,
    }

    impl Journal {
        fn attached(&self) -> Vec<u32> {
            self.attached.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }

        fn torn_down(&self) -> Vec<(u32, Option<String>)> {
            self.torn_down.lock().unwrap_or_else(PoisonError::into_inner).clone()
        }
    }

    /// An attachment that writes down which thread tears it down.
    struct FakeAttachment {
        number: u32,
        queue: Arc<ReportQueue>,
        journal: Arc<Journal>,
    }

    impl FakeAttachment {
        fn new(journal: &Arc<Journal>) -> Self {
            let mut attached = journal.attached.lock().unwrap_or_else(PoisonError::into_inner);
            let number = u32::try_from(attached.len()).unwrap_or(u32::MAX) + 1;
            attached.push(number);
            Self { number, queue: Arc::new(ReportQueue::new()), journal: Arc::clone(journal) }
        }
    }

    impl Attachment for FakeAttachment {
        fn queue(&self) -> &Arc<ReportQueue> {
            &self.queue
        }
    }

    impl Drop for FakeAttachment {
        fn drop(&mut self) {
            let thread = thread::current().name().map(str::to_owned);
            self.journal
                .torn_down
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((self.number, thread));
        }
    }

    type FakeJob = Box<dyn FnOnce(&Links<FakeAttachment>) + Send>;

    /// A thread named like the run loop's that owns the links and runs the jobs it is sent,
    /// as the real one does. Ending it drops the links on that thread.
    struct FakeLoopThread {
        jobs: Option<Sender<FakeJob>>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeLoopThread {
        fn start() -> Self {
            let (jobs, inbox) = mpsc::channel::<FakeJob>();
            let thread = thread::Builder::new()
                .name(LOOP_THREAD.to_owned())
                .spawn(move || {
                    let links = Links::<FakeAttachment>::new();
                    for job in inbox {
                        job(&links);
                    }
                })
                .unwrap();
            Self { jobs: Some(jobs), thread: Some(thread) }
        }

        /// Runs `job` on the thread and returns what it returns.
        fn request<T: Send + 'static>(
            &self,
            job: impl FnOnce(&Links<FakeAttachment>) -> T + Send + 'static,
        ) -> T {
            let (answer, answered) = mpsc::channel();
            let job: FakeJob = Box::new(move |links| {
                let _ = answer.send(job(links));
            });
            self.jobs.as_ref().unwrap().send(job).unwrap();
            answered.recv_timeout(Duration::from_secs(5)).unwrap()
        }

        fn open(&self, id: DeviceId, journal: &Arc<Journal>) -> Arc<ReportQueue> {
            let journal = Arc::clone(journal);
            self.request(move |links| links.open(id, || FakeAttachment::new(&journal)))
        }

        fn forget_unlisted(&self, listed: Vec<DeviceId>) {
            self.request(move |links| links.forget_unlisted(&listed));
        }

        /// Ends the thread, which drops what it still holds, and waits for it.
        fn end(mut self) {
            self.jobs = None;
            if let Some(thread) = self.thread.take() {
                thread.join().unwrap();
            }
        }
    }

    fn report(byte: u8) -> InputEntry {
        frame_input_report(&[byte; 64])
    }

    fn key(id: u64) -> DeviceId {
        DeviceId(id)
    }

    #[test]
    fn an_unplugged_device_is_torn_down_on_the_loop_thread_while_a_caller_holds_its_queue() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let held_by_caller = run_loop.open(key(1), &journal);

        run_loop.forget_unlisted(Vec::new());

        assert_eq!(
            journal.torn_down(),
            [(1, Some(LOOP_THREAD.to_owned()))],
            "(teardown): expected one, on the run loop thread, with the caller still holding the queue"
        );
        drop(held_by_caller);
        assert_eq!(
            journal.torn_down().len(),
            1,
            "(teardown): expected the caller's drop to add none"
        );
        run_loop.end();
    }

    #[test]
    fn a_caller_dropping_its_queue_first_tears_nothing_down_off_the_loop_thread() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let held_by_caller = run_loop.open(key(1), &journal);

        thread::Builder::new()
            .name("fake-caller".to_owned())
            .spawn(move || drop(held_by_caller))
            .unwrap()
            .join()
            .unwrap();

        assert!(
            journal.torn_down().is_empty(),
            "(teardown): expected none while the device is attached | received: {:?}",
            journal.torn_down()
        );
        run_loop.forget_unlisted(Vec::new());
        assert_eq!(journal.torn_down(), [(1, Some(LOOP_THREAD.to_owned()))]);
        run_loop.end();
    }

    #[test]
    fn ending_the_loop_thread_tears_down_what_is_attached_on_it() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let _first = run_loop.open(key(1), &journal);
        let _second = run_loop.open(key(2), &journal);

        run_loop.end();

        let mut torn_down = journal.torn_down();
        torn_down.sort();
        assert_eq!(
            torn_down,
            [(1, Some(LOOP_THREAD.to_owned())), (2, Some(LOOP_THREAD.to_owned()))]
        );
    }

    #[test]
    fn a_queue_closed_as_failed_on_a_listed_device_is_attached_again_not_refused() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let failed = run_loop.open(key(7), &journal);
        failed.close(Closed::Failed("input report callback: aborted".to_owned()));

        let again = run_loop.open(key(7), &journal);

        assert!(!Arc::ptr_eq(&failed, &again), "(queue): expected a new one after the failure");
        assert!(!again.is_closed(), "(queue): expected the new one open");
        assert_eq!(journal.attached(), [1, 2], "(attachments): expected the device attached twice");
        assert_eq!(
            journal.torn_down(),
            [(1, Some(LOOP_THREAD.to_owned()))],
            "(teardown): expected the failed attachment taken down on the loop thread"
        );
        assert_eq!(again.pop(SOON).unwrap(), None, "(read): expected a quiet open queue");
        assert!(
            failed.pop(SOON).is_err(),
            "(old read): expected the old holder to see the failure"
        );
        run_loop.end();
    }

    #[test]
    fn a_queue_closed_as_unplugged_on_a_device_the_list_still_has_is_attached_again() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let removed = run_loop.open(key(7), &journal);
        removed.close(Closed::Unplugged);

        let again = run_loop.open(key(7), &journal);

        assert!(!again.is_closed(), "(queue): expected the new one open");
        assert_eq!(journal.attached(), [1, 2]);
        run_loop.end();
    }

    #[test]
    fn an_open_device_keeps_its_attachment_and_forgets_what_waited_in_its_queue() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let first = run_loop.open(key(3), &journal);
        assert!(first.push(report(1)));

        let second = run_loop.open(key(3), &journal);

        assert!(Arc::ptr_eq(&first, &second), "(queue): expected the same one");
        assert_eq!(journal.attached(), [1], "(attachments): expected one for the device");
        assert_eq!(second.pop(SOON).unwrap(), None, "(read): expected the old report forgotten");
        assert!(journal.torn_down().is_empty());
        run_loop.end();
    }

    #[test]
    fn devices_that_are_still_listed_keep_their_attachments() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let kept = run_loop.open(key(1), &journal);
        let _gone = run_loop.open(key(2), &journal);

        run_loop.forget_unlisted(vec![key(1)]);

        assert_eq!(journal.torn_down(), [(2, Some(LOOP_THREAD.to_owned()))]);
        assert!(!kept.is_closed(), "(queue): expected the listed device's queue open");
        assert_eq!(run_loop.request(|links| links.len()), 1);
        run_loop.end();
    }

    #[test]
    fn a_read_waiting_on_a_device_that_is_no_longer_listed_ends_with_an_unplugged_error() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let queue = run_loop.open(key(5), &journal);

        run_loop.forget_unlisted(Vec::new());

        let error = queue.pop(Duration::from_secs(5)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected, "received: {error}");
        run_loop.end();
    }

    #[test]
    fn with_reaches_an_attached_device_and_says_none_for_another() {
        let journal = Arc::new(Journal::default());
        let run_loop = FakeLoopThread::start();
        let _queue = run_loop.open(key(4), &journal);

        let found = run_loop.request(|links| links.with(key(4), |link| link.number));
        let missing = run_loop.request(|links| links.with(key(9), |link| link.number));

        assert_eq!(found, Some(1));
        assert_eq!(missing, None);
        assert!(!run_loop.request(|links| links.is_empty()));
        run_loop.end();
    }
}
