// SPDX-License-Identifier: GPL-3.0-or-later

//! A write handed to the write thread, which its caller may stop waiting for.
//!
//! The write call blocks, and cannot be interrupted. A caller that gives up at its timeout
//! while the call ahead of it is still stuck leaves its own write queued; once the stuck
//! call returns, that write must not go out, or a packet of an exchange that already failed
//! would reach the key in the middle of the next CTAPHID transaction. The caller sets a flag
//! when it gives up, and the job looks at it first.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;

/// The flag a caller sets when it stops waiting for its write.
#[derive(Debug, Clone, Default)]
pub struct Abandoned(Arc<AtomicBool>);

impl Abandoned {
    /// A flag that is not set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records that nobody waits for the write any more.
    pub fn set(&self) {
        self.0.store(true, Ordering::Release);
    }

    /// Whether the caller gave up.
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// The job that runs `write` and tells `done` what it returned, unless `abandoned` is set by
/// then: nothing is written, and `write` is dropped unrun, so what it holds (the device it
/// was lent) is given back as it is after a write.
pub fn abandonable_write<S>(
    abandoned: Abandoned,
    done: SyncSender<S>,
    write: impl FnOnce() -> S + Send + 'static,
) -> impl FnOnce() + Send + 'static
where
    S: Send + 'static,
{
    move || {
        if abandoned.is_set() {
            drop(write);
            return;
        }
        // The caller may give up between the check and here, and then nobody is told.
        let _ = done.send(write());
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{self, Receiver};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use super::*;

    /// Releases a counter when dropped, as the device a write was lent does.
    struct FakeLentDevice {
        returned: Arc<AtomicUsize>,
    }

    impl Drop for FakeLentDevice {
        fn drop(&mut self) {
            self.returned.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// A thread that runs the jobs it is sent one after the other, as the write thread does.
    struct FakeWriteThread {
        jobs: Option<mpsc::Sender<Box<dyn FnOnce() + Send>>>,
        thread: Option<JoinHandle<()>>,
    }

    impl FakeWriteThread {
        fn start() -> Self {
            let (jobs, inbox) = mpsc::channel::<Box<dyn FnOnce() + Send>>();
            let thread = thread::spawn(move || {
                for job in inbox {
                    job();
                }
            });
            Self { jobs: Some(jobs), thread: Some(thread) }
        }

        fn run(&self, job: impl FnOnce() + Send + 'static) {
            self.jobs.as_ref().unwrap().send(Box::new(job)).unwrap();
        }

        fn finish(mut self) {
            self.jobs = None;
            self.thread.take().unwrap().join().unwrap();
        }
    }

    fn written(counter: &Arc<AtomicUsize>) -> usize {
        counter.load(Ordering::SeqCst)
    }

    #[test]
    fn a_write_nobody_gave_up_on_is_written_and_answered() {
        let abandoned = Abandoned::new();
        let writes = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        let job = abandonable_write(abandoned, done_tx, {
            let writes = Arc::clone(&writes);
            move || {
                writes.fetch_add(1, Ordering::SeqCst);
                7
            }
        });

        job();

        assert_eq!(done_rx.try_recv(), Ok(7), "(answer): expected what the write returned");
        assert_eq!(written(&writes), 1);
    }

    #[test]
    fn a_write_its_caller_gave_up_on_is_not_written_and_gives_back_what_it_was_lent() {
        let abandoned = Abandoned::new();
        abandoned.set();
        let writes = Arc::new(AtomicUsize::new(0));
        let returned = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx): (_, Receiver<i32>) = mpsc::sync_channel(1);
        let lent = FakeLentDevice { returned: Arc::clone(&returned) };
        let job = abandonable_write(abandoned, done_tx, {
            let writes = Arc::clone(&writes);
            move || {
                let _lent = &lent;
                writes.fetch_add(1, Ordering::SeqCst);
                0
            }
        });

        job();

        assert_eq!(written(&writes), 0, "(write): expected none after the caller gave up");
        assert_eq!(returned.load(Ordering::SeqCst), 1, "(device): expected it given back once");
        assert!(done_rx.try_recv().is_err(), "(answer): expected none for an abandoned write");
    }

    #[test]
    fn a_write_queued_behind_a_stuck_one_is_not_sent_once_its_waiter_timed_out() {
        let write_thread = FakeWriteThread::start();
        let writes = Arc::new(AtomicUsize::new(0));
        let (stuck_started_tx, stuck_started_rx) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel::<()>(1);
        // The first write hangs inside the call, as a key that never answers does.
        write_thread.run(move || {
            let _ = stuck_started_tx.send(());
            let _ = release_rx.recv_timeout(Duration::from_secs(10));
        });
        stuck_started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // The second queues behind it, and its waiter gives up.
        let abandoned = Abandoned::new();
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        write_thread.run(abandonable_write(abandoned.clone(), done_tx, {
            let writes = Arc::clone(&writes);
            move || {
                writes.fetch_add(1, Ordering::SeqCst);
                0
            }
        }));
        assert_eq!(done_rx.recv_timeout(Duration::from_millis(50)).ok(), None::<i32>);
        abandoned.set();

        release_tx.send(()).unwrap();
        write_thread.finish();

        assert_eq!(
            written(&writes),
            0,
            "(write): expected the abandoned write never to reach the device"
        );
    }

    #[test]
    fn the_flag_is_shared_by_its_clones_and_starts_unset() {
        let flag = Abandoned::new();
        let clone = flag.clone();
        assert!(!flag.is_set());

        clone.set();

        assert!(flag.is_set(), "(flag): expected the caller's flag to show the job's clone set");
    }
}
