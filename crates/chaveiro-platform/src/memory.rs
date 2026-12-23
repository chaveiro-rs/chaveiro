// SPDX-License-Identifier: GPL-3.0-or-later

//! Keeping key material out of swap, crash dumps and the reach of other processes.
//!
//! [`LockedMemory`] is the [`MemoryGuard`] the daemon registers with
//! [`chaveiro_core::secret::set_memory_guard`]: it pins the pages under every secret buffer
//! with `mlock` or `VirtualLock`. Small secrets share pages, so pins are counted per page
//! and a page is released only when the last secret on it is gone.
//!
//! [`harden_process`] applies the process-wide measures once at startup: no core dumps and
//! no ptrace by the same user and no privileges gained through `execve` on Linux; on
//! Windows a larger working set for `VirtualLock`,
//! no crash dialogs, no heap in crash reports, and access lists on the process, its threads
//! and, for the daemon, its token's default list, that keep the user's other processes
//! from reading this one's memory or taking over its threads. A daemon hardened that way
//! starts the programs that harden themselves with [`crate::process::spawn_restricted`],
//! whose process and first thread are born with the same lists, and makes the pipes they
//! need inside [`crate::process::with_default_access`].
//!
//! On Windows, whoever launched the process keeps the full-access process handle
//! `CreateProcess` returned, and another process of the same user can duplicate it out of
//! that launcher. The agent closes that gap by starting again out of the launcher's reach:
//! see [`crate::restart`].

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};

use chaveiro_core::secret::MemoryGuard;

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use unix as sys;
#[cfg(windows)]
use windows as sys;
#[cfg(windows)]
pub(crate) use windows::{restrict_process_and_threads, restricted_descriptor};

/// How one hardening measure went.
#[derive(Debug)]
pub enum MeasureOutcome {
    /// The measure is in effect.
    Applied,
    /// This system has no such measure.
    Unsupported,
    /// The system call failed; the process runs without the measure.
    Failed(io::Error),
}

impl MeasureOutcome {
    /// True when the measure is in effect.
    #[must_use]
    pub fn is_applied(&self) -> bool {
        matches!(self, Self::Applied)
    }
}

impl fmt::Display for MeasureOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Applied => f.write_str("applied"),
            Self::Unsupported => f.write_str("unsupported"),
            Self::Failed(error) => write!(f, "failed: {error}"),
        }
    }
}

/// What [`harden_process`] did, one field per measure, for the daemon to log.
///
/// Measures of another system are [`MeasureOutcome::Unsupported`].
#[derive(Debug)]
pub struct Hardening {
    /// Linux `prctl(PR_SET_DUMPABLE, 0)`: no core dump, and processes of the same user can
    /// no longer attach with ptrace or read `/proc/<pid>/mem`. macOS
    /// `ptrace(PT_DENY_ATTACH)`: debuggers cannot attach through `ptrace` (the Mach task
    /// port is governed by code signing instead).
    pub not_dumpable: MeasureOutcome,
    /// Unix `setrlimit(RLIMIT_CORE, 0)`, soft and hard: no core file even if the process
    /// becomes dumpable again.
    pub core_size_zeroed: MeasureOutcome,
    /// Linux `prctl(PR_SET_NO_NEW_PRIVS, 1)`: neither this process nor a program it starts
    /// gains privileges through `execve`, so a set-user-ID program or one with file
    /// capabilities runs with this process's privileges. Inherited by every child and
    /// never undone.
    pub no_new_privileges: MeasureOutcome,
    /// Windows: the minimum working set raised so `VirtualLock` has room for the secrets.
    pub working_set_raised: MeasureOutcome,
    /// Windows `SetErrorMode`: a crash ends the process without a dialog that keeps it,
    /// and its memory, around.
    pub error_dialogs_suppressed: MeasureOutcome,
    /// Windows `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`: crash reports for this
    /// process carry no heap.
    pub crash_report_heap_excluded: MeasureOutcome,
    /// Windows: an access list that lets other processes of the same user query,
    /// wait for and terminate this one, and nothing else.
    pub process_access_restricted: MeasureOutcome,
    /// Windows: the same list on every thread that exists. Without it, a process of the
    /// same user could suspend a thread and rewrite its context.
    pub thread_access_restricted: MeasureOutcome,
    /// Windows: the same list as the token's default list, so threads and other unnamed
    /// objects created later are born with it.
    pub default_access_restricted: MeasureOutcome,
}

impl Hardening {
    /// Every measure as [`MeasureOutcome::Unsupported`]; each system fills in its own.
    fn unsupported() -> Self {
        Self {
            not_dumpable: MeasureOutcome::Unsupported,
            core_size_zeroed: MeasureOutcome::Unsupported,
            no_new_privileges: MeasureOutcome::Unsupported,
            working_set_raised: MeasureOutcome::Unsupported,
            error_dialogs_suppressed: MeasureOutcome::Unsupported,
            crash_report_heap_excluded: MeasureOutcome::Unsupported,
            process_access_restricted: MeasureOutcome::Unsupported,
            thread_access_restricted: MeasureOutcome::Unsupported,
            default_access_restricted: MeasureOutcome::Unsupported,
        }
    }

    /// Each measure with a stable name, for logging them in one loop.
    #[must_use]
    pub fn measures(&self) -> [(&'static str, &MeasureOutcome); 9] {
        [
            ("not_dumpable", &self.not_dumpable),
            ("core_size_zeroed", &self.core_size_zeroed),
            ("no_new_privileges", &self.no_new_privileges),
            ("working_set_raised", &self.working_set_raised),
            ("error_dialogs_suppressed", &self.error_dialogs_suppressed),
            ("crash_report_heap_excluded", &self.crash_report_heap_excluded),
            ("process_access_restricted", &self.process_access_restricted),
            ("thread_access_restricted", &self.thread_access_restricted),
            ("default_access_restricted", &self.default_access_restricted),
        ]
    }
}

/// Which process is being hardened, which decides what it may restrict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningScope {
    /// The daemon: every measure, including the token's default access list on Windows.
    /// Its children then start through [`crate::process::spawn_restricted`], or, when they
    /// need pipes of the user's normal access, with those made inside
    /// [`crate::process::with_default_access`].
    Daemon,
    /// The prompter and the GUI, which the daemon starts with
    /// [`crate::process::spawn_restricted`]: the same measures, except that the user's
    /// normal default list is not kept. These programs start no programs and make no pipes
    /// of their own, so they live with the restricted list for good. Their process and
    /// first thread are born restricted, but their token starts with the user's normal
    /// default list, so this is what restricts it, from `main` on; it also sweeps the
    /// threads that exist by then.
    Leaf,
    /// A command that ends by starting a program of the user's (`chaveiro run`). Nothing is
    /// applied that the program would inherit: on Linux and macOS the core dump limit stays
    /// and new privileges stay allowed, so `sudo` still works under it, and on Windows the
    /// child is started inside [`crate::process::with_default_access`], as the daemon's
    /// pipes are made.
    Launcher,
}

/// Applies the process-wide hardening of this system for `scope`, best effort, and
/// reports each step.
///
/// Call it once, early, before any secret is loaded. The measures cannot be undone, so a
/// test calls it only in a child process.
#[must_use]
pub fn harden_process(scope: HardeningScope) -> Hardening {
    sys::harden_process(scope)
}

/// See [`crate::process::with_default_access`].
pub(crate) fn with_open_window<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    sys::with_open_window(work)
}

/// See [`crate::process::spawn_restricted`].
pub(crate) fn spawn_restricted(
    request: crate::process::ChildRequest,
) -> io::Result<crate::process::ChildProcess> {
    sys::spawn_restricted(request)
}

/// See [`crate::process::spawn_restricted_after`].
pub(crate) fn spawn_restricted_after<P>(
    prepare: impl FnOnce() -> io::Result<(crate::process::ChildRequest, P)>,
) -> io::Result<(crate::process::ChildProcess, P)> {
    sys::spawn_restricted_after(prepare)
}

/// Pins and releases whole pages. The system implementation calls `mlock`/`VirtualLock`;
/// tests use a recording fake.
trait PagePinner: Send + Sync {
    fn page_size(&self) -> usize;
    /// Pins `length` bytes from the page-aligned address `start`.
    fn pin(&self, start: usize, length: usize) -> io::Result<()>;
    /// Releases what [`PagePinner::pin`] pinned.
    fn unpin(&self, start: usize, length: usize) -> io::Result<()>;
}

/// The operating system's page locking.
struct SystemPages;

impl PagePinner for SystemPages {
    fn page_size(&self) -> usize {
        sys::page_size()
    }

    fn pin(&self, start: usize, length: usize) -> io::Result<()> {
        sys::pin_pages(start, length)
    }

    fn unpin(&self, start: usize, length: usize) -> io::Result<()> {
        sys::unpin_pages(start, length)
    }
}

/// How many live regions touch a page, and whether the page is pinned.
#[derive(Clone, Copy)]
struct PageHolders {
    regions: usize,
    pinned: bool,
}

/// Per-page reference counts in front of a [`PagePinner`].
///
/// A page stays in the map while any region on it is alive, pinned or not. Recording a
/// page whose pin failed matters: otherwise a later region would pin it, and the unlock of
/// the earlier region would release that pin while the later one still needs it.
struct PageLedger<P> {
    pinner: P,
    pages: Mutex<BTreeMap<usize, PageHolders>>,
    failures: AtomicU64,
}

impl<P: PagePinner> PageLedger<P> {
    const fn new(pinner: P) -> Self {
        Self { pinner, pages: Mutex::new(BTreeMap::new()), failures: AtomicU64::new(0) }
    }

    /// The addresses of the pages under `length > 0` bytes at `start`, in order.
    fn pages_under(&self, start: usize, length: usize) -> impl Iterator<Item = usize> {
        let page_size = self.pinner.page_size().max(1);
        let first = start - start % page_size;
        let end = start.saturating_add(length - 1);
        let last = end - end % page_size;
        (first..=last).step_by(page_size)
    }

    fn lock_range(&self, start: usize, length: usize) {
        if length == 0 {
            return;
        }
        let page_size = self.pinner.page_size().max(1);
        let mut pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
        let mut unpinned = Vec::new();
        for page in self.pages_under(start, length) {
            let holders = pages.entry(page).or_insert(PageHolders { regions: 0, pinned: false });
            holders.regions += 1;
            // A page whose earlier pin failed is retried here.
            if !holders.pinned {
                unpinned.push(page);
            }
        }
        for (run_start, run_length) in contiguous_runs(&unpinned, page_size) {
            if self.pinner.pin(run_start, run_length).is_err() {
                self.failures.fetch_add(1, Ordering::Relaxed);
                // `mlock` can fail with part of the run already locked, and that part would
                // count against RLIMIT_MEMLOCK for good. Every page of the run is unpinned
                // in the ledger, so releasing all of it takes no pin from another region.
                // Best effort: an unpin of pages that were never locked may fail.
                let _ = self.pinner.unpin(run_start, run_length);
                continue;
            }
            for page in (run_start..run_start + run_length).step_by(page_size) {
                if let Some(holders) = pages.get_mut(&page) {
                    holders.pinned = true;
                }
            }
        }
    }

    fn unlock_range(&self, start: usize, length: usize) {
        if length == 0 {
            return;
        }
        let page_size = self.pinner.page_size().max(1);
        let mut pages = self.pages.lock().unwrap_or_else(PoisonError::into_inner);
        let mut released = Vec::new();
        for page in self.pages_under(start, length) {
            // A page that is not in the map was never locked through this ledger.
            if let Entry::Occupied(mut entry) = pages.entry(page) {
                let holders = entry.get_mut();
                holders.regions = holders.regions.saturating_sub(1);
                if holders.regions == 0 && entry.remove().pinned {
                    released.push(page);
                }
            }
        }
        for (run_start, run_length) in contiguous_runs(&released, page_size) {
            if self.pinner.unpin(run_start, run_length).is_err() {
                self.failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Groups ascending page addresses into `(start, length)` runs of adjacent pages, so a
/// multi-page region costs one system call.
fn contiguous_runs(pages: &[usize], page_size: usize) -> Vec<(usize, usize)> {
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for &page in pages {
        match runs.last_mut() {
            Some((start, length)) if *start + *length == page => *length += page_size,
            _ => runs.push((page, page_size)),
        }
    }
    runs
}

/// The [`MemoryGuard`] that pins secret buffers in RAM.
///
/// Register one for the whole process:
///
/// ```no_run
/// use chaveiro_platform::memory::LockedMemory;
///
/// static GUARD: LockedMemory = LockedMemory::new();
/// chaveiro_core::secret::set_memory_guard(&GUARD);
/// ```
///
/// A failed pin does not fail the secret; it is counted in [`LockedMemory::failures`] so the
/// daemon can log it once.
pub struct LockedMemory {
    ledger: PageLedger<SystemPages>,
}

impl fmt::Debug for LockedMemory {
    // Counts only: the page addresses say where the secrets are.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pages = self.ledger.pages.lock().unwrap_or_else(PoisonError::into_inner).len();
        f.debug_struct("LockedMemory")
            .field("pages", &pages)
            .field("failures", &self.failures())
            .finish()
    }
}

impl LockedMemory {
    /// A guard with nothing pinned. `const` so it can live in a `static`.
    #[must_use]
    pub const fn new() -> Self {
        Self { ledger: PageLedger::new(SystemPages) }
    }

    /// How many pin or unpin system calls have failed since the guard was created.
    ///
    /// On Linux a pin fails when `RLIMIT_MEMLOCK` is exhausted; on Windows when the
    /// working set minimum is, which [`harden_process`] raises.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.ledger.failures.load(Ordering::Relaxed)
    }
}

impl Default for LockedMemory {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryGuard for LockedMemory {
    fn lock(&self, region: &[u8]) {
        self.ledger.lock_range(region.as_ptr().expose_provenance(), region.len());
    }

    fn unlock(&self, region: &[u8]) {
        self.ledger.unlock_range(region.as_ptr().expose_provenance(), region.len());
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Output};

    use super::*;

    const PAGE: usize = 4096;

    /// One call the ledger made to the pinner.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum PinCall {
        Pin(usize, usize),
        Unpin(usize, usize),
    }

    /// Records pin and unpin calls instead of making them; pins fail while `refuse_pins`
    /// is set, as `mlock` does over `RLIMIT_MEMLOCK`.
    #[derive(Default)]
    struct RecordingPagePinner {
        calls: Mutex<Vec<PinCall>>,
        refuse_pins: std::sync::atomic::AtomicBool,
    }

    impl PagePinner for RecordingPagePinner {
        fn page_size(&self) -> usize {
            PAGE
        }

        fn pin(&self, start: usize, length: usize) -> io::Result<()> {
            self.calls.lock().unwrap().push(PinCall::Pin(start, length));
            if self.refuse_pins.load(Ordering::Relaxed) {
                return Err(io::Error::from(io::ErrorKind::OutOfMemory));
            }
            Ok(())
        }

        fn unpin(&self, start: usize, length: usize) -> io::Result<()> {
            self.calls.lock().unwrap().push(PinCall::Unpin(start, length));
            Ok(())
        }
    }

    fn recording_ledger() -> PageLedger<RecordingPagePinner> {
        PageLedger::new(RecordingPagePinner::default())
    }

    fn take_calls(ledger: &PageLedger<RecordingPagePinner>) -> Vec<PinCall> {
        std::mem::take(&mut *ledger.pinner.calls.lock().unwrap())
    }

    #[test]
    fn two_secrets_on_one_page_share_a_single_pin() {
        let ledger = recording_ledger();
        ledger.lock_range(0x10_010, 32);
        ledger.lock_range(0x10_800, 32);
        assert_eq!(take_calls(&ledger), [PinCall::Pin(0x10_000, PAGE)]);

        ledger.unlock_range(0x10_010, 32);
        assert_eq!(take_calls(&ledger), [], "(unlock of the first secret): expected no unpin");
        ledger.unlock_range(0x10_800, 32);
        assert_eq!(take_calls(&ledger), [PinCall::Unpin(0x10_000, PAGE)]);
        assert_eq!(ledger.failures.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn region_across_pages_is_pinned_in_one_call_and_overlap_only_adds_new_pages() {
        let ledger = recording_ledger();
        // From the end of page 0x20000 into page 0x22000.
        ledger.lock_range(0x20_ff0, PAGE + 0x20);
        assert_eq!(take_calls(&ledger), [PinCall::Pin(0x20_000, 3 * PAGE)]);
        // Pages 0x22000 (pinned already) and 0x23000 (new).
        ledger.lock_range(0x22_100, PAGE);
        assert_eq!(take_calls(&ledger), [PinCall::Pin(0x23_000, PAGE)]);

        ledger.unlock_range(0x20_ff0, PAGE + 0x20);
        assert_eq!(take_calls(&ledger), [PinCall::Unpin(0x20_000, 2 * PAGE)]);
        ledger.unlock_range(0x22_100, PAGE);
        assert_eq!(take_calls(&ledger), [PinCall::Unpin(0x22_000, 2 * PAGE)]);
    }

    #[test]
    fn failed_pin_is_counted_retried_and_never_releases_a_later_pin() {
        let ledger = recording_ledger();
        ledger.pinner.refuse_pins.store(true, Ordering::Relaxed);
        ledger.lock_range(0x30_000, 16);
        assert_eq!(ledger.failures.load(Ordering::Relaxed), 1);
        assert_eq!(
            take_calls(&ledger),
            [PinCall::Pin(0x30_000, PAGE), PinCall::Unpin(0x30_000, PAGE)],
            "(failed pin): expected the run released, in case part of it got locked"
        );

        ledger.pinner.refuse_pins.store(false, Ordering::Relaxed);
        ledger.lock_range(0x30_100, 16);
        assert_eq!(
            take_calls(&ledger),
            [PinCall::Pin(0x30_000, PAGE)],
            "(second lock): expected a retry of the page whose pin failed"
        );

        // The secret whose pin failed goes first; the page is still needed by the second.
        ledger.unlock_range(0x30_000, 16);
        assert_eq!(take_calls(&ledger), [], "(unlock of the unpinned secret): expected no unpin");
        ledger.unlock_range(0x30_100, 16);
        assert_eq!(take_calls(&ledger), [PinCall::Unpin(0x30_000, PAGE)]);
        assert_eq!(ledger.failures.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn failed_pin_releases_only_its_own_run() {
        let ledger = recording_ledger();
        ledger.lock_range(0x60_000, 16);
        ledger.pinner.refuse_pins.store(true, Ordering::Relaxed);
        // Pages 0x60000 (pinned already), 0x61000 and 0x62000.
        ledger.lock_range(0x60_800, 2 * PAGE);
        assert_eq!(
            take_calls(&ledger),
            [
                PinCall::Pin(0x60_000, PAGE),
                PinCall::Pin(0x61_000, 2 * PAGE),
                PinCall::Unpin(0x61_000, 2 * PAGE),
            ],
            "(failed pin next to a pinned page): expected only the failed run released"
        );
    }

    #[test]
    fn empty_and_unknown_regions_make_no_calls() {
        let ledger = recording_ledger();
        ledger.lock_range(0x40_000, 0);
        ledger.unlock_range(0x40_000, 0);
        ledger.unlock_range(0x50_000, 64);
        assert_eq!(take_calls(&ledger), []);
    }

    #[test]
    fn contiguous_runs_merge_adjacent_pages_only() {
        let pages = [0x1000, 0x2000, 0x4000, 0x5000, 0x6000, 0x9000];
        assert_eq!(
            contiguous_runs(&pages, 0x1000),
            [(0x1000, 0x2000), (0x4000, 0x3000), (0x9000, 0x1000)]
        );
        assert_eq!(contiguous_runs(&[], 0x1000), []);
    }

    /// Kilobytes locked by this process, from `/proc/self/status`.
    #[cfg(target_os = "linux")]
    fn locked_kilobytes() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let line = status.lines().find(|line| line.starts_with("VmLck:")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse().unwrap()
    }

    #[test]
    fn locked_memory_pins_and_releases_a_real_buffer() {
        let guard = LockedMemory::new();
        let buffer = vec![0x5A_u8; 64].into_boxed_slice();
        #[cfg(target_os = "linux")]
        let before = locked_kilobytes();

        guard.lock(&buffer);
        let idle = "LockedMemory { pages: 0, failures: 0 }";
        assert_ne!(format!("{guard:?}"), idle, "(guard while locked): expected pages > 0");
        #[cfg(target_os = "linux")]
        {
            let during = locked_kilobytes();
            assert!(
                during > before,
                "(VmLck): expected more than {before} kB | received: {during} kB"
            );
        }
        guard.unlock(&buffer);

        // On Windows VirtualUnlock fails on a page that is not locked, so no failure after
        // the unlock also proves the lock took.
        assert_eq!(
            format!("{guard:?}"),
            idle,
            "(guard after unlock): expected no pages, no failures"
        );
        #[cfg(target_os = "linux")]
        {
            let after = locked_kilobytes();
            assert_eq!(after, before, "(VmLck): expected {before} kB again | received: {after} kB");
        }
        assert_eq!(LockedMemory::default().failures(), 0);
    }

    #[test]
    fn measures_are_named_in_field_order_and_display_their_outcome() {
        let mut hardening = Hardening::unsupported();
        hardening.not_dumpable = MeasureOutcome::Applied;
        hardening.process_access_restricted =
            MeasureOutcome::Failed(io::Error::new(io::ErrorKind::PermissionDenied, "denied"));
        let rendered: Vec<String> = hardening
            .measures()
            .iter()
            .map(|(name, outcome)| format!("{name}={outcome}"))
            .collect();
        assert_eq!(
            rendered,
            [
                "not_dumpable=applied",
                "core_size_zeroed=unsupported",
                "no_new_privileges=unsupported",
                "working_set_raised=unsupported",
                "error_dialogs_suppressed=unsupported",
                "crash_report_heap_excluded=unsupported",
                "process_access_restricted=failed: denied",
                "thread_access_restricted=unsupported",
                "default_access_restricted=unsupported",
            ]
        );
        assert!(hardening.not_dumpable.is_applied());
        assert!(!hardening.core_size_zeroed.is_applied());
    }

    /// Set in a re-executed test binary, where the child half of a hardening test runs.
    pub(super) const HARDENED_CHILD_VARIABLE: &str = "CHAVEIRO_TEST_HARDENED_CHILD";

    /// True in the child process of a hardening test.
    #[cfg(unix)]
    pub(super) fn is_hardened_child() -> bool {
        std::env::var_os(HARDENED_CHILD_VARIABLE).is_some()
    }

    /// The role a re-executed test binary plays, when a test needs more than one kind of
    /// child: the value of [`HARDENED_CHILD_VARIABLE`].
    #[cfg(windows)]
    pub(super) fn hardened_child_role() -> Option<String> {
        std::env::var(HARDENED_CHILD_VARIABLE).ok()
    }

    /// A command that runs exactly one test of this binary, `module::name` with `module`
    /// from `module_path!()`, as the child half of a hardening test.
    pub(super) fn hardened_child_command(module: &str, name: &str) -> Command {
        // The test filter is the path without the crate name.
        let module = module.split_once("::").map_or("", |(_, rest)| rest);
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
            .env(HARDENED_CHILD_VARIABLE, "1");
        command
    }

    /// Checks that the child ran its one test and it passed: a filter that matched nothing
    /// would also exit with success.
    pub(super) fn assert_child_test_passed(output: &Output) {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed"),
            "(child test): expected one passing test | received: {}\n{stdout}\n{stderr}",
            output.status
        );
    }
}
