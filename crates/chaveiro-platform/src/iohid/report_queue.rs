// SPDX-License-Identifier: GPL-3.0-or-later

//! The queue between IOKit's input report callback, which runs on the run loop thread, and
//! the blocking read of whoever speaks to the device.
//!
//! The queue is bounded, so a device that talks while nobody reads cannot grow the agent:
//! past [`QUEUE_CAPACITY`] reports the oldest is dropped. A read waits for the next report
//! with a timeout. Closing the queue (a device unplugged, a callback that failed) ends the
//! reads that wait, after the reports that arrived before it.

use std::collections::VecDeque;
use std::io;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::{REPORT_SIZE, Report};

/// How many reports wait for a read. A CTAPHID message is at most 129 reports, and the
/// exchange reads each as it comes, so this is room for a slow reader, not for a flood.
pub const QUEUE_CAPACITY: usize = 64;

/// What the callback delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputEntry {
    /// A report of [`REPORT_SIZE`] bytes.
    Report(Report),
    /// A report of another size, kept as its size: the read says so, as a hidraw read does.
    Malformed(usize),
}

/// The entry for the `bytes` of one input report. A device without report IDs, which a FIDO
/// device is, delivers the 64 bytes with no ID in front of them.
#[must_use]
pub fn frame_input_report(bytes: &[u8]) -> InputEntry {
    match <Report>::try_from(bytes) {
        Ok(report) => InputEntry::Report(report),
        Err(_) => InputEntry::Malformed(bytes.len()),
    }
}

/// Why a queue was closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Closed {
    /// The device was unplugged.
    Unplugged,
    /// The device's callback reported this failure.
    Failed(String),
}

/// A bounded queue of input reports, with a closing that ends the waits.
#[derive(Debug)]
pub struct ReportQueue {
    capacity: usize,
    state: Mutex<State>,
    arrived: Condvar,
}

#[derive(Debug, Default)]
struct State {
    entries: VecDeque<InputEntry>,
    closed: Option<Closed>,
    dropped: u64,
}

impl Default for ReportQueue {
    fn default() -> Self {
        Self::with_capacity(QUEUE_CAPACITY)
    }
}

impl ReportQueue {
    /// An empty queue of [`QUEUE_CAPACITY`] reports.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty queue of `capacity` reports (at least one).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self { capacity: capacity.max(1), state: Mutex::default(), arrived: Condvar::new() }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while the lock is held leaves nothing half-done: every change is one call.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Adds `entry`, and drops the oldest when the queue is full. Nothing is added to a
    /// closed queue. Returns whether `entry` is now waiting for a read.
    pub fn push(&self, entry: InputEntry) -> bool {
        let mut state = self.lock();
        if state.closed.is_some() {
            return false;
        }
        if state.entries.len() >= self.capacity {
            state.entries.pop_front();
            state.dropped += 1;
        }
        state.entries.push_back(entry);
        drop(state);
        self.arrived.notify_one();
        true
    }

    /// Closes the queue for `reason`: the reads that wait end once the reports that came
    /// before are read. The first reason stays.
    pub fn close(&self, reason: Closed) {
        let mut state = self.lock();
        if state.closed.is_none() {
            state.closed = Some(reason);
        }
        drop(state);
        self.arrived.notify_all();
    }

    /// Whether the queue was closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.lock().closed.is_some()
    }

    /// Forgets the reports that wait, and leaves the queue as open or closed as it is. For
    /// a device opened again: what it said before belongs to an exchange that is over.
    pub fn discard_waiting(&self) {
        self.lock().entries.clear();
    }

    /// How many reports were dropped because the queue was full.
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    /// Waits at most `timeout` for the next report and returns it, or `None` when none came.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidData`] for a report that is not 64 bytes (the report is
    /// consumed), and, once the queue is closed and empty, [`io::ErrorKind::NotConnected`]
    /// for an unplugged device or [`io::ErrorKind::Other`] for a failure.
    pub fn pop(&self, timeout: Duration) -> io::Result<Option<Report>> {
        let deadline = Instant::now().checked_add(timeout);
        let mut state = self.lock();
        loop {
            if let Some(entry) = state.entries.pop_front() {
                return match entry {
                    InputEntry::Report(report) => Ok(Some(report)),
                    InputEntry::Malformed(size) => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "(iohid read): expected a report of {REPORT_SIZE} bytes | received: {size} bytes"
                        ),
                    )),
                };
            }
            if let Some(reason) = &state.closed {
                return Err(closed_error(reason));
            }
            // A timeout too long for the clock is a wait with no end, one wake-up at a time.
            let remaining = match deadline {
                Some(deadline) => deadline.saturating_duration_since(Instant::now()),
                None => Duration::from_secs(3600),
            };
            if remaining.is_zero() {
                return Ok(None);
            }
            state = self
                .arrived
                .wait_timeout(state, remaining)
                .map_err(|_| {
                    io::Error::other("(iohid read): expected the queue lock | received: poisoned")
                })?
                .0;
        }
    }
}

fn closed_error(reason: &Closed) -> io::Error {
    match reason {
        Closed::Unplugged => io::Error::new(
            io::ErrorKind::NotConnected,
            "(iohid read): expected a report | received: the device was unplugged",
        ),
        Closed::Failed(why) => {
            io::Error::other(format!("(iohid read): expected a report | received: {why}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    fn report(first: u8) -> Report {
        let mut report = [0u8; REPORT_SIZE];
        report[0] = first;
        report
    }

    #[test]
    fn a_report_of_64_bytes_is_framed_as_a_report() {
        let bytes = report(7);

        assert_eq!(frame_input_report(&bytes), InputEntry::Report(bytes));
    }

    #[test]
    fn a_report_of_another_size_is_framed_with_its_size() {
        for size in [0, 1, 63, 65, 90] {
            assert_eq!(
                frame_input_report(&vec![1u8; size]),
                InputEntry::Malformed(size),
                "(size {size})"
            );
        }
    }

    #[test]
    fn reports_come_out_in_the_order_they_went_in() {
        let queue = ReportQueue::new();
        queue.push(InputEntry::Report(report(1)));
        queue.push(InputEntry::Report(report(2)));

        assert_eq!(queue.pop(Duration::ZERO).unwrap(), Some(report(1)));
        assert_eq!(queue.pop(Duration::ZERO).unwrap(), Some(report(2)));
        assert_eq!(queue.pop(Duration::ZERO).unwrap(), None);
    }

    #[test]
    fn a_read_with_nothing_to_read_gives_none_after_the_timeout_and_not_before() {
        let queue = ReportQueue::new();
        let started = Instant::now();

        let received = queue.pop(Duration::from_millis(80)).unwrap();

        assert_eq!(received, None);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(70) && waited < Duration::from_secs(5),
            "(wait): expected about 80 ms | received: {waited:?}"
        );
    }

    #[test]
    fn a_report_that_arrives_during_the_wait_ends_it() {
        let queue = Arc::new(ReportQueue::new());
        let sender = {
            let queue = Arc::clone(&queue);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(30));
                queue.push(InputEntry::Report(report(9)));
            })
        };
        let started = Instant::now();

        let received = queue.pop(Duration::from_secs(10)).unwrap();

        assert_eq!(received, Some(report(9)));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "(wait): expected the report to end it early | received: {:?}",
            started.elapsed()
        );
        sender.join().unwrap();
    }

    #[test]
    fn a_full_queue_drops_the_oldest_report_and_counts_it() {
        let queue = ReportQueue::with_capacity(3);
        for first in 1..=5 {
            assert!(queue.push(InputEntry::Report(report(first))));
        }

        assert_eq!(queue.dropped(), 2);
        let kept: Vec<u8> =
            std::iter::from_fn(|| queue.pop(Duration::ZERO).unwrap()).map(|r| r[0]).collect();
        assert_eq!(kept, [3, 4, 5], "(reports kept): expected the newest three");
    }

    #[test]
    fn a_queue_never_holds_more_than_its_capacity() {
        let queue = ReportQueue::new();
        for round in 0..(QUEUE_CAPACITY * 3) {
            queue.push(InputEntry::Report(report(u8::try_from(round % 200).unwrap())));
        }

        let held = std::iter::from_fn(|| queue.pop(Duration::ZERO).unwrap()).count();

        assert_eq!(held, QUEUE_CAPACITY);
        assert_eq!(queue.dropped(), u64::try_from(QUEUE_CAPACITY * 2).unwrap());
    }

    #[test]
    fn a_queue_of_capacity_zero_still_holds_one_report() {
        let queue = ReportQueue::with_capacity(0);
        queue.push(InputEntry::Report(report(1)));
        queue.push(InputEntry::Report(report(2)));

        assert_eq!(queue.pop(Duration::ZERO).unwrap(), Some(report(2)));
    }

    #[test]
    fn discarding_the_waiting_reports_leaves_the_queue_open_and_empty() {
        let queue = ReportQueue::new();
        queue.push(InputEntry::Report(report(1)));
        queue.push(InputEntry::Report(report(2)));

        queue.discard_waiting();

        assert_eq!(queue.pop(Duration::ZERO).unwrap(), None);
        assert!(!queue.is_closed());
        assert!(queue.push(InputEntry::Report(report(3))));
    }

    #[test]
    fn discarding_the_waiting_reports_does_not_reopen_a_closed_queue() {
        let queue = ReportQueue::new();
        queue.close(Closed::Unplugged);

        queue.discard_waiting();

        assert!(queue.is_closed());
        assert_eq!(queue.pop(Duration::ZERO).unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn a_report_of_the_wrong_size_is_refused_with_its_size_and_the_next_one_is_read() {
        let queue = ReportQueue::new();
        queue.push(frame_input_report(&[1u8; 20]));
        queue.push(InputEntry::Report(report(4)));

        let error = queue.pop(Duration::ZERO).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("received: 20 bytes"), "received: {error}");
        assert_eq!(queue.pop(Duration::ZERO).unwrap(), Some(report(4)));
    }

    #[test]
    fn a_device_unplugged_ends_a_read_that_waits_with_an_error_that_says_so() {
        let queue = Arc::new(ReportQueue::new());
        let unplugger = {
            let queue = Arc::clone(&queue);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(30));
                queue.close(Closed::Unplugged);
            })
        };
        let started = Instant::now();

        let error = queue.pop(Duration::from_secs(10)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotConnected, "received: {error}");
        assert!(error.to_string().contains("unplugged"), "received: {error}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "(wait): expected the removal to end it early | received: {:?}",
            started.elapsed()
        );
        unplugger.join().unwrap();
    }

    #[test]
    fn reports_that_came_before_the_removal_are_read_before_the_error() {
        let queue = ReportQueue::new();
        queue.push(InputEntry::Report(report(1)));
        queue.close(Closed::Unplugged);

        assert_eq!(queue.pop(Duration::ZERO).unwrap(), Some(report(1)));
        assert_eq!(queue.pop(Duration::ZERO).unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn nothing_is_added_to_a_closed_queue() {
        let queue = ReportQueue::new();
        queue.close(Closed::Unplugged);

        assert!(!queue.push(InputEntry::Report(report(1))));
        assert_eq!(queue.pop(Duration::ZERO).unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn the_first_reason_a_queue_was_closed_for_stays() {
        let queue = ReportQueue::new();
        queue.close(Closed::Failed("callback status 5".to_owned()));
        queue.close(Closed::Unplugged);

        let error = queue.pop(Duration::ZERO).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(error.to_string().contains("callback status 5"), "received: {error}");
    }

    #[test]
    fn a_timeout_too_long_for_the_clock_waits_and_ends_with_a_report() {
        let queue = Arc::new(ReportQueue::new());
        let sender = {
            let queue = Arc::clone(&queue);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                queue.push(InputEntry::Report(report(3)));
            })
        };

        let received = queue.pop(Duration::MAX).unwrap();

        assert_eq!(received, Some(report(3)));
        sender.join().unwrap();
    }
}
