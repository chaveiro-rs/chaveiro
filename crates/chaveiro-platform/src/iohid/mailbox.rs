// SPDX-License-Identifier: GPL-3.0-or-later

//! The jobs other threads give to the thread that owns the `IOHIDManager`.
//!
//! IOKit objects are touched on one thread only, the one whose run loop delivers their
//! callbacks. Another thread posts a job here and wakes that run loop, which then takes
//! the jobs and runs each with what it owns (`C`: the manager). The mailbox is bounded, and
//! once closed it takes no more, so a request made to a thread that has ended fails at
//! once instead of waiting for an answer that cannot come.

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// How many jobs wait for the thread. A request waits for its answer, and one is open at a
/// time, so this is far above what waits in practice.
pub const MAX_PENDING_JOBS: usize = 64;

/// A job: run once on the owning thread, with what that thread owns.
pub type Job<C> = Box<dyn FnOnce(&C) + Send>;

/// Why a job was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostError {
    /// The thread ended or is ending: nothing will run the job.
    Closed,
    /// [`MAX_PENDING_JOBS`] jobs wait already.
    Full,
}

impl fmt::Display for PostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => write!(
                f,
                "(iohid job): expected the run loop thread to take it | received: the thread has ended"
            ),
            Self::Full => write!(
                f,
                "(iohid job): expected the run loop thread to take it | received: {MAX_PENDING_JOBS} jobs already wait"
            ),
        }
    }
}

impl std::error::Error for PostError {}

/// The jobs waiting for a thread, and whether it takes more.
pub struct Mailbox<C> {
    state: Mutex<State<C>>,
}

struct State<C> {
    jobs: VecDeque<Job<C>>,
    closed: bool,
}

impl<C> Default for Mailbox<C> {
    fn default() -> Self {
        Self { state: Mutex::new(State { jobs: VecDeque::new(), closed: false }) }
    }
}

impl<C> fmt::Debug for Mailbox<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.lock();
        f.debug_struct("Mailbox")
            .field("waiting", &state.jobs.len())
            .field("closed", &state.closed)
            .finish()
    }
}

impl<C> Mailbox<C> {
    /// An empty, open mailbox.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, State<C>> {
        // A panic while the lock is held leaves nothing half-done: every change is one call.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `job` behind the ones that wait.
    ///
    /// # Errors
    ///
    /// [`PostError::Closed`] after [`Self::close`], and [`PostError::Full`] at
    /// [`MAX_PENDING_JOBS`] waiting jobs. The job is dropped unrun in both cases.
    pub fn post(&self, job: impl FnOnce(&C) + Send + 'static) -> Result<(), PostError> {
        let mut state = self.lock();
        if state.closed {
            return Err(PostError::Closed);
        }
        if state.jobs.len() >= MAX_PENDING_JOBS {
            return Err(PostError::Full);
        }
        state.jobs.push_back(Box::new(job));
        Ok(())
    }

    /// Takes every job that waits, in the order they were posted.
    #[must_use]
    pub fn take(&self) -> Vec<Job<C>> {
        self.lock().jobs.drain(..).collect()
    }

    /// Takes no more jobs. The ones that wait stay for [`Self::take`].
    pub fn close(&self) {
        self.lock().closed = true;
    }

    /// Whether [`Self::close`] was called.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().closed
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// What the thread that owns the mailbox owns, in a test: the jobs it ran, in order.
    #[derive(Default)]
    struct FakeOwner {
        ran: Mutex<Vec<&'static str>>,
    }

    fn run_all(mailbox: &Mailbox<FakeOwner>, owner: &FakeOwner) {
        for job in mailbox.take() {
            job(owner);
        }
    }

    #[test]
    fn jobs_run_in_the_order_they_were_posted_with_what_the_owner_owns() {
        let mailbox = Mailbox::<FakeOwner>::new();
        for name in ["first", "second", "third"] {
            mailbox.post(move |owner| owner.ran.lock().unwrap().push(name)).unwrap();
        }
        let owner = FakeOwner::default();

        run_all(&mailbox, &owner);

        assert_eq!(*owner.ran.lock().unwrap(), ["first", "second", "third"]);
        assert!(mailbox.take().is_empty(), "(jobs left): expected none after a take");
    }

    #[test]
    fn a_job_posted_after_the_close_is_refused_and_never_runs() {
        let mailbox = Mailbox::<FakeOwner>::new();
        mailbox.close();
        let ran = Arc::new(AtomicUsize::new(0));
        let witness = Arc::clone(&ran);

        let outcome = mailbox.post(move |_| {
            witness.fetch_add(1, Ordering::SeqCst);
        });

        assert_eq!(outcome, Err(PostError::Closed));
        assert!(mailbox.is_closed());
        run_all(&mailbox, &FakeOwner::default());
        assert_eq!(ran.load(Ordering::SeqCst), 0, "(job runs): expected none");
    }

    #[test]
    fn the_jobs_posted_before_the_close_are_still_taken() {
        let mailbox = Mailbox::<FakeOwner>::new();
        mailbox.post(|owner| owner.ran.lock().unwrap().push("before")).unwrap();
        mailbox.close();
        let owner = FakeOwner::default();

        run_all(&mailbox, &owner);

        assert_eq!(*owner.ran.lock().unwrap(), ["before"]);
    }

    #[test]
    fn a_mailbox_holds_at_most_64_jobs() {
        let mailbox = Mailbox::<FakeOwner>::new();
        for _ in 0..MAX_PENDING_JOBS {
            mailbox.post(|_| {}).unwrap();
        }

        assert_eq!(mailbox.post(|_| {}), Err(PostError::Full));
        assert_eq!(mailbox.take().len(), MAX_PENDING_JOBS);
        assert!(mailbox.post(|_| {}).is_ok(), "(post after a take): expected room again");
    }

    #[test]
    fn a_refused_job_is_dropped_so_what_it_holds_is_released() {
        let mailbox = Mailbox::<FakeOwner>::new();
        mailbox.close();
        let witness = Arc::new(());
        let held = Arc::clone(&witness);

        let _ = mailbox.post(move |_| drop(held));

        assert_eq!(Arc::strong_count(&witness), 1, "(refused job): expected it dropped");
    }

    #[test]
    fn a_job_posted_from_another_thread_runs_on_the_one_that_takes_it() {
        let mailbox = Arc::new(Mailbox::<FakeOwner>::new());
        let poster = {
            let mailbox = Arc::clone(&mailbox);
            std::thread::spawn(move || {
                mailbox.post(|owner| owner.ran.lock().unwrap().push("posted")).unwrap();
            })
        };
        poster.join().unwrap();
        let owner = FakeOwner::default();

        run_all(&mailbox, &owner);

        assert_eq!(*owner.ran.lock().unwrap(), ["posted"]);
    }

    #[test]
    fn a_refusal_names_its_reason() {
        assert!(PostError::Closed.to_string().contains("thread has ended"));
        assert!(PostError::Full.to_string().contains("64 jobs"));
    }
}
