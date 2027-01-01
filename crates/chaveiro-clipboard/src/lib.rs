// SPDX-License-Identifier: GPL-3.0-or-later

//! Copying values, and taking secrets back off the clipboard. The password manager window
//! and `chaveiro vault get --copy` use it, so a secret copied from either carries the same
//! hints and leaves the clipboard the same way.
//!
//! Slint offers no clipboard to an application: only its text fields copy and paste, with
//! no way to mark a value as sensitive. [`SystemClipboard`] uses `arboard`, which Slint's
//! winit backend already links:
//!
//! - **Windows**: a secret carries the formats that keep it out of clipboard monitors,
//!   clipboard history (Win+V) and the cloud clipboard
//!   (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`,
//!   `CanUploadToCloudClipboard`). Whether the clipboard still holds it is told by the
//!   clipboard's sequence number, so the secret is never read back.
//! - **Linux**: X11, which Wayland desktops also serve through XWayland. A secret carries
//!   `x-kde-passwordManagerHint`, which KDE's Klipper and other history managers honour.
//!   Whether the clipboard still holds it is told by comparing a keyed hash of the text.
//!   The clipboard on X11 lives in the process that copied: it is gone when that process
//!   ends, unless a clipboard manager takes it over first. Clearing writes an empty
//!   text instead of giving the selection up: under WSLg, Weston takes a selection nobody
//!   owns and offers the Windows clipboard's copy of the secret again, so giving it up
//!   clears nothing, on either side.
//! - **macOS**: a secret carries `org.nspasteboard.ConcealedType`, which clipboard history
//!   managers that follow nspasteboard.org skip, and is written for this Mac only
//!   (`NSPasteboardContentsCurrentHostOnly`), so Universal Clipboard does not hand it to
//!   the user's other devices. Whether the clipboard still holds it is told by a keyed
//!   hash of the text, as on Linux.
//!
//! [`ClipboardWatch`] keeps the bookkeeping: what was copied, when it has to go, and whether
//! it is still there to be taken away. Time is passed in, so tests run on a made-up clock.
//! After clearing it checks that the secret is gone, so a program never reports a clear
//! that did not happen.

use std::hash::{BuildHasher, RandomState};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

mod concealed;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// How long a copied secret stays on the clipboard when the daemon does not report the
/// configuration's `clipboard_clear`: the default of that setting.
pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

/// What identifies one copy on the clipboard, without the copied text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClipboardMark {
    /// The clipboard's sequence number after the copy, where the system keeps one.
    pub sequence: Option<u32>,
    /// A keyed hash of the copied text.
    pub digest: u64,
}

/// What a look at the clipboard found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holding {
    /// The copy this program made.
    Ours,
    /// Something else, or nothing: not the secret.
    Other,
    /// The clipboard could not be read: another program had it open, or the selection
    /// owner did not answer. Not the same as holding something else.
    Unreadable,
}

/// A clipboard a program can copy to.
pub trait SecretClipboard {
    /// Whether the clipboard can be reached at all, checked before a secret is taken out
    /// of the vault to be copied: a clipboard that opens only on the first copy would say
    /// it cannot after the secret was released.
    ///
    /// # Errors
    ///
    /// The clipboard could not be opened; the message says why.
    fn ready(&mut self) -> Result<(), String> {
        Ok(())
    }

    /// Puts `text` on the clipboard. `sensitive` asks the system to keep it out of
    /// clipboard history and synchronisation.
    ///
    /// # Errors
    ///
    /// The clipboard could not be opened or written; the message says why.
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String>;

    /// What the clipboard holds now, against the copy `mark` was given for.
    fn holding(&mut self, mark: &ClipboardMark) -> Holding;

    /// Empties the clipboard, or puts an empty text on it where that is what reaches every
    /// copy of it.
    ///
    /// # Errors
    ///
    /// The clipboard could not be opened or emptied.
    fn clear(&mut self) -> Result<(), String>;
}

/// The system clipboard. It is opened on the first copy: a program that copies nothing
/// never connects to it.
pub struct SystemClipboard {
    clipboard: Option<arboard::Clipboard>,
    /// The key of the hashes in [`ClipboardMark`], new for each process.
    keys: RandomState,
    /// When this clipboard last wrote, for the pause X11 wants before it is dropped.
    #[cfg(all(unix, not(target_os = "macos")))]
    last_write: Option<Instant>,
}

/// How long arboard wants a write to have been on the X11 selection before the clipboard is
/// dropped, so a clipboard manager gets to take it over; arboard prints a two-line hint
/// when the drop comes sooner than its own 100 ms, and a little more is added for the
/// time between its stamp and ours.
#[cfg(all(unix, not(target_os = "macos")))]
const X11_HANDOFF: Duration = Duration::from_millis(110);

/// How much longer a clipboard written at `last_write` has to stay before it is dropped.
#[cfg(all(unix, not(target_os = "macos")))]
fn handoff_wait(last_write: Option<Instant>, now: Instant) -> Duration {
    last_write
        .map_or(Duration::ZERO, |at| X11_HANDOFF.saturating_sub(now.saturating_duration_since(at)))
}

/// A program that copies, clears the clipboard and ends has dropped it milliseconds after
/// the write, which arboard answers by printing a hint on a terminal that is meant for
/// programs that forgot to keep it: `Cleared the clipboard.` was followed by "dropped very
/// quickly". The pause here is what the hint asks for; a clipboard written long ago, or
/// never, drops at once.
#[cfg(all(unix, not(target_os = "macos")))]
impl Drop for SystemClipboard {
    fn drop(&mut self) {
        if self.clipboard.is_some() {
            thread::sleep(handoff_wait(self.last_write, Instant::now()));
        }
    }
}

impl Default for SystemClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClipboard {
    /// A clipboard not opened yet.
    #[must_use]
    pub fn new() -> Self {
        Self {
            clipboard: None,
            keys: RandomState::new(),
            #[cfg(all(unix, not(target_os = "macos")))]
            last_write: None,
        }
    }

    /// Notes that the clipboard was just written to.
    fn wrote(&mut self) {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            self.last_write = Some(Instant::now());
        }
    }

    fn open(&mut self) -> Result<&mut arboard::Clipboard, String> {
        if self.clipboard.is_none() {
            let clipboard = arboard::Clipboard::new()
                .map_err(|error| format!("(clipboard): expected it to open | received: {error}"))?;
            self.clipboard = Some(clipboard);
        }
        self.clipboard.as_mut().ok_or_else(|| "(clipboard): expected it open".to_owned())
    }

    fn digest(&self, text: &str) -> u64 {
        self.keys.hash_one(text)
    }
}

/// The clipboard's sequence number, where the system keeps one.
fn sequence_number() -> Option<u32> {
    #[cfg(windows)]
    {
        windows::sequence_number()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

#[cfg(windows)]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtWindows;
    clipboard.set().exclude_from_monitoring().exclude_from_history().exclude_from_cloud().text(text)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    use arboard::SetExtLinux;
    clipboard.set().exclude_from_history().text(text)
}

#[cfg(target_os = "macos")]
fn put_sensitive(_clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    // Not through arboard: it clears the pasteboard itself before writing, which would drop
    // the current-host-only option set here.
    macos::put_concealed(text).map_err(|description| arboard::Error::Unknown { description })
}

#[cfg(not(any(windows, unix)))]
fn put_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    clipboard.set_text(text)
}

/// The result of a copy, after taking back what a failed copy of a secret left on the
/// clipboard. arboard on Windows writes the text first and the formats that keep it out of
/// the history after it, so a failure of those leaves the secret there without them, and
/// nobody to clear it: the caller only learns that the copy failed. `changed` says whether
/// the clipboard changed during the copy; when it did not, it still holds what the user had
/// on it, which stays. So it does when another program kept the clipboard open and nothing
/// was written: the change is that program's.
fn emptied_after_a_failed_copy(
    written: Result<(), arboard::Error>,
    changed: bool,
    empty: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let Err(error) = written else { return Ok(()) };
    let failure = format!("(clipboard): expected to copy | received: {error}");
    let wrote = changed && !matches!(error, arboard::Error::ClipboardOccupied);
    if wrote && let Err(stuck) = empty() {
        return Err(format!("{failure}; the secret may still be on the clipboard: {stuck}"));
    }
    Err(failure)
}

impl SecretClipboard for SystemClipboard {
    fn ready(&mut self) -> Result<(), String> {
        self.open().map(|_| ())
    }

    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
        let digest = self.digest(text);
        let before = sequence_number();
        let clipboard = self.open()?;
        let written =
            if sensitive { put_sensitive(clipboard, text) } else { clipboard.set_text(text) };
        self.wrote();
        let changed = sensitive && sequence_number() != before;
        emptied_after_a_failed_copy(written, changed, || self.clear())?;
        Ok(ClipboardMark { sequence: sequence_number(), digest })
    }

    fn holding(&mut self, mark: &ClipboardMark) -> Holding {
        if let (Some(copied), Some(now)) = (mark.sequence, sequence_number()) {
            return if copied == now { Holding::Ours } else { Holding::Other };
        }
        let Ok(clipboard) = self.open() else { return Holding::Unreadable };
        match clipboard.get_text() {
            Ok(mut text) => {
                let holding =
                    if self.digest(&text) == mark.digest { Holding::Ours } else { Holding::Other };
                text.zeroize();
                holding
            }
            // No text on it: whatever it holds, it is not the secret.
            Err(arboard::Error::ContentNotAvailable) => Holding::Other,
            Err(_) => Holding::Unreadable,
        }
    }

    fn clear(&mut self) -> Result<(), String> {
        let clipboard = self.open()?;
        // On X11 `arboard::Clipboard::clear` gives the selection up. Under WSLg, Weston then
        // takes it and offers the text it mirrored to Windows: the secret stays on both
        // sides. Owning the selection with an empty text reaches Windows at once, and is as
        // good as empty everywhere else. The selection is kept, not given up after the
        // write: Weston may not have read the empty text yet and would keep the secret.
        #[cfg(all(unix, not(target_os = "macos")))]
        let emptied = clipboard.set_text("");
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        let emptied = clipboard.clear();
        self.wrote();
        emptied.map_err(|error| format!("(clipboard): expected to empty it | received: {error}"))
    }
}

/// A secret on the clipboard that has to be taken off it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingClear {
    mark: ClipboardMark,
    /// What was copied, in words: "password", "card number".
    label: String,
    deadline: Instant,
}

/// What a clipboard check did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearOutcome {
    /// The time has not come.
    NotYet,
    /// The secret was still there and is gone now.
    Cleared,
    /// Something else had been copied since: the clipboard was left alone.
    Replaced,
    /// The clipboard could not be emptied, or still held the secret afterwards.
    Failed(String),
    /// The clipboard was emptied, but could not be read afterwards to see that the secret
    /// is gone.
    Unconfirmed(String),
}

/// How many times a clipboard that cannot be read is read before the watch goes on
/// without the answer.
const READ_ATTEMPTS: u32 = 3;

/// The pause between two reads. The reads run on the caller's thread, so the whole wait
/// stays under `READ_ATTEMPTS - 1` of these.
const READ_PAUSE: Duration = Duration::from_millis(20);

/// Looks at the clipboard, again after a short pause while it cannot be read: another
/// program that has it open for a moment is the usual cause.
fn holding_after_retries(clipboard: &mut dyn SecretClipboard, mark: &ClipboardMark) -> Holding {
    let mut holding = clipboard.holding(mark);
    for _ in 1..READ_ATTEMPTS {
        if holding != Holding::Unreadable {
            break;
        }
        thread::sleep(READ_PAUSE);
        holding = clipboard.holding(mark);
    }
    holding
}

/// The secret copied last, until it is off the clipboard.
#[derive(Debug, Default)]
pub struct ClipboardWatch {
    pending: Option<PendingClear>,
}

impl ClipboardWatch {
    /// A watch with nothing to clear.
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// Remembers that a secret was copied at `now` and has to go `keep_for` later. It
    /// replaces any earlier one: the clipboard holds one value.
    pub fn copied(&mut self, mark: ClipboardMark, label: &str, now: Instant, keep_for: Duration) {
        self.pending =
            Some(PendingClear { mark, label: label.to_owned(), deadline: now + keep_for });
    }

    /// Forgets the secret without touching the clipboard: something that is not a secret
    /// was copied over it.
    pub fn forget(&mut self) {
        self.pending = None;
    }

    /// What is on the clipboard and how many whole seconds it has left, rounded up.
    #[must_use]
    pub fn countdown(&self, now: Instant) -> Option<(&str, u64)> {
        self.pending.as_ref().map(|pending| {
            let left = pending.deadline.saturating_duration_since(now);
            (pending.label.as_str(), left.as_millis().div_ceil(1000).try_into().unwrap_or(u64::MAX))
        })
    }

    /// When the secret has to go.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|pending| pending.deadline)
    }

    /// Clears the clipboard if the time has come and it still holds the secret.
    pub fn tick(&mut self, clipboard: &mut dyn SecretClipboard, now: Instant) -> ClearOutcome {
        match &self.pending {
            Some(pending) if pending.deadline <= now => self.clear_now(clipboard),
            _ => ClearOutcome::NotYet,
        }
    }

    /// Clears the clipboard now if it still holds the secret, whatever the time: the
    /// program is going away. [`ClearOutcome::NotYet`] when there is nothing to clear.
    ///
    /// A clipboard that cannot be read, even after a few tries, is cleared anyway: the
    /// secret may well be on it, and leaving it there is worse than emptying a copy that
    /// was not ours. Only then can the clear not be confirmed, and the outcome says so.
    pub fn clear_now(&mut self, clipboard: &mut dyn SecretClipboard) -> ClearOutcome {
        let Some(pending) = self.pending.take() else { return ClearOutcome::NotYet };
        if holding_after_retries(clipboard, &pending.mark) == Holding::Other {
            return ClearOutcome::Replaced;
        }
        if let Err(message) = clipboard.clear() {
            return ClearOutcome::Failed(message);
        }
        // A clear the system accepted is not always a clear that happened: a bridge to
        // another clipboard can put the secret straight back.
        match holding_after_retries(clipboard, &pending.mark) {
            Holding::Ours => ClearOutcome::Failed(format!(
                "(clipboard): expected the {} gone after clearing | received: still there",
                pending.label
            )),
            Holding::Other => ClearOutcome::Cleared,
            Holding::Unreadable => ClearOutcome::Unconfirmed(format!(
                "(clipboard): expected to read it after clearing the {} | received: it cannot be read",
                pending.label
            )),
        }
    }
}

/// A clipboard in memory, for tests: it keeps its text and counts changes the way the
/// Windows clipboard does.
#[cfg(any(test, feature = "fake"))]
#[derive(Debug, Default)]
pub struct FakeClipboard {
    /// What it holds.
    pub text: Option<String>,
    /// Whether the last copy asked to be kept out of history.
    pub sensitive: bool,
    /// Bumped by every change.
    pub sequence: u32,
    /// The error the next copy fails with.
    pub fail_next: Option<String>,
    /// How many reads from now fail as unreadable, before they work.
    pub unreadable_reads: u32,
}

#[cfg(any(test, feature = "fake"))]
impl FakeClipboard {
    /// Another program copies `text`.
    pub fn copied_elsewhere(&mut self, text: &str) {
        self.text = Some(text.to_owned());
        self.sensitive = false;
        self.sequence += 1;
    }
}

#[cfg(any(test, feature = "fake"))]
impl SecretClipboard for FakeClipboard {
    fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
        if let Some(message) = self.fail_next.take() {
            return Err(message);
        }
        self.text = Some(text.to_owned());
        self.sensitive = sensitive;
        self.sequence += 1;
        Ok(ClipboardMark { sequence: Some(self.sequence), digest: 0 })
    }

    fn holding(&mut self, mark: &ClipboardMark) -> Holding {
        if self.unreadable_reads > 0 {
            self.unreadable_reads -= 1;
            return Holding::Unreadable;
        }
        if mark.sequence == Some(self.sequence) { Holding::Ours } else { Holding::Other }
    }

    fn clear(&mut self) -> Result<(), String> {
        self.text = None;
        self.sequence += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: when the formats that keep a secret out of the history could not be
    /// written, the copy failed with the secret left on the clipboard for good.
    #[test]
    fn a_failed_copy_of_a_secret_takes_back_what_it_wrote_and_nothing_else() {
        let failed = || Err(arboard::Error::Unknown { description: "no marker".to_owned() });
        let failure = |result: Result<(), String>| result.unwrap_err();
        let copy_error = "(clipboard): expected to copy | received: Unknown error while interacting with the clipboard: no marker";
        let mut clipboard = FakeClipboard::default();
        clipboard.copied_elsewhere("hunter2");

        let untouched = emptied_after_a_failed_copy(failed(), false, || clipboard.clear());
        assert_eq!(failure(untouched), copy_error, "(nothing written)");
        let copied = emptied_after_a_failed_copy(Ok(()), true, || clipboard.clear());
        assert_eq!(copied, Ok(()), "(copy that worked)");
        // Regression: a change another program made while it kept the clipboard open was
        // taken for the copy's own, and cleared.
        let occupied = Err(arboard::Error::ClipboardOccupied);
        let occupied = emptied_after_a_failed_copy(occupied, true, || clipboard.clear());
        assert!(occupied.is_err(), "(clipboard held by another program): expected an error");
        assert_eq!(
            clipboard.text.as_deref(),
            Some("hunter2"),
            "(all three): expected it left alone"
        );

        let half_done = emptied_after_a_failed_copy(failed(), true, || clipboard.clear());
        assert_eq!(failure(half_done), copy_error, "(half done): expected the first failure");
        assert_eq!(clipboard.text, None, "(half done): expected the secret gone");

        let stuck = emptied_after_a_failed_copy(failed(), true, || Err("busy".to_owned()));
        assert_eq!(
            failure(stuck),
            format!("{copy_error}; the secret may still be on the clipboard: busy"),
            "(half done, and not emptied)"
        );
    }

    fn copied_secret(clipboard: &mut FakeClipboard, watch: &mut ClipboardWatch, start: Instant) {
        let mark = clipboard.put("hunter2", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
    }

    #[test]
    fn a_secret_is_cleared_when_its_time_is_up_and_not_before() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        assert!(clipboard.sensitive);
        assert_eq!(watch.countdown(start), Some(("password", 30)));
        assert_eq!(watch.countdown(start + Duration::from_millis(2_500)), Some(("password", 28)));
        assert_eq!(watch.deadline(), Some(start + CLEAR_AFTER));

        assert_eq!(
            watch.tick(&mut clipboard, start + Duration::from_secs(29)),
            ClearOutcome::NotYet
        );
        assert_eq!(clipboard.text.as_deref(), Some("hunter2"));
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Cleared);
        assert_eq!(clipboard.text, None);
        assert_eq!(
            watch.countdown(start + CLEAR_AFTER),
            None,
            "(watch): expected it empty after a clear"
        );
    }

    #[test]
    fn something_copied_since_is_left_alone() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        clipboard.copied_elsewhere("a link");
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Replaced);
        assert_eq!(clipboard.text.as_deref(), Some("a link"));
    }

    #[test]
    fn clearing_at_exit_does_not_wait_for_the_deadline() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        assert_eq!(watch.clear_now(&mut clipboard), ClearOutcome::NotYet);
        copied_secret(&mut clipboard, &mut watch, start);
        assert_eq!(watch.clear_now(&mut clipboard), ClearOutcome::Cleared);
        assert_eq!(clipboard.text, None);
    }

    #[test]
    fn a_later_copy_replaces_the_earlier_deadline_and_forget_drops_it() {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        let later = start + Duration::from_secs(10);
        let mark = clipboard.put("123456", true).unwrap();
        watch.copied(mark, "one-time code", later, CLEAR_AFTER);
        assert_eq!(watch.countdown(later), Some(("one-time code", 30)));
        watch.forget();
        assert_eq!(watch.deadline(), None);
        assert_eq!(watch.tick(&mut clipboard, later + CLEAR_AFTER), ClearOutcome::NotYet);
        assert_eq!(clipboard.text.as_deref(), Some("123456"));
    }

    /// A clipboard that cannot be emptied.
    struct StuckClipboard;

    impl SecretClipboard for StuckClipboard {
        fn put(&mut self, _: &str, _: bool) -> Result<ClipboardMark, String> {
            Ok(ClipboardMark { sequence: Some(1), digest: 0 })
        }
        fn holding(&mut self, _: &ClipboardMark) -> Holding {
            Holding::Ours
        }
        fn clear(&mut self) -> Result<(), String> {
            Err("(clipboard): expected to empty it | received: busy".to_owned())
        }
    }

    #[test]
    fn a_clipboard_that_cannot_be_emptied_says_so() {
        let mut watch = ClipboardWatch::new();
        let start = Instant::now();
        let mark = StuckClipboard.put("x", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
        assert_eq!(
            watch.tick(&mut StuckClipboard, start + CLEAR_AFTER),
            ClearOutcome::Failed("(clipboard): expected to empty it | received: busy".to_owned())
        );
    }

    /// A clipboard that accepts a clear and keeps its text, the way WSLg put a secret back
    /// on X11 when the selection was given up.
    struct ClipboardThatPutsTheSecretBack {
        inner: FakeClipboard,
    }

    impl SecretClipboard for ClipboardThatPutsTheSecretBack {
        fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
            self.inner.put(text, sensitive)
        }
        fn holding(&mut self, mark: &ClipboardMark) -> Holding {
            self.inner.holding(mark)
        }
        fn clear(&mut self) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn a_clear_that_leaves_the_secret_is_reported_as_failed() {
        let mut clipboard = ClipboardThatPutsTheSecretBack { inner: FakeClipboard::default() };
        let mut watch = ClipboardWatch::new();
        let start = Instant::now();
        let mark = clipboard.put("hunter2", true).unwrap();
        watch.copied(mark, "password", start, CLEAR_AFTER);
        assert_eq!(
            watch.tick(&mut clipboard, start + CLEAR_AFTER),
            ClearOutcome::Failed(
                "(clipboard): expected the password gone after clearing | received: still there"
                    .to_owned()
            )
        );
        assert_eq!(watch.deadline(), None, "(watch): expected it to stop retrying");
    }

    /// A secret is on the clipboard, and the first `unreadable_reads` reads of it fail.
    fn copied_secret_behind_unreadable_reads(
        unreadable_reads: u32,
    ) -> (FakeClipboard, ClipboardWatch, Instant) {
        let (mut clipboard, mut watch, start) =
            (FakeClipboard::default(), ClipboardWatch::new(), Instant::now());
        copied_secret(&mut clipboard, &mut watch, start);
        clipboard.unreadable_reads = unreadable_reads;
        (clipboard, watch, start)
    }

    #[test]
    fn a_read_that_fails_then_shows_our_copy_clears_it() {
        let (mut clipboard, mut watch, start) = copied_secret_behind_unreadable_reads(2);
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Cleared);
        assert_eq!(clipboard.text, None, "(clipboard): expected the secret cleared");
    }

    #[test]
    fn a_read_that_fails_then_shows_other_content_leaves_it_alone() {
        let (mut clipboard, mut watch, start) = copied_secret_behind_unreadable_reads(2);
        // Whoever copied since is seen once the clipboard can be read.
        clipboard.copied_elsewhere("a link");
        assert_eq!(watch.tick(&mut clipboard, start + CLEAR_AFTER), ClearOutcome::Replaced);
        assert_eq!(clipboard.text.as_deref(), Some("a link"), "(clipboard): expected it untouched");
    }

    #[test]
    fn a_clipboard_that_is_never_readable_is_cleared_and_the_clear_reported_unconfirmed() {
        let (mut clipboard, mut watch, start) = copied_secret_behind_unreadable_reads(u32::MAX);
        assert_eq!(
            watch.tick(&mut clipboard, start + CLEAR_AFTER),
            ClearOutcome::Unconfirmed(
                "(clipboard): expected to read it after clearing the password | received: it cannot be read"
                    .to_owned()
            )
        );
        assert_eq!(clipboard.text, None, "(clipboard): expected it cleared although unreadable");
        assert_eq!(watch.deadline(), None, "(watch): expected it to stop retrying");
    }

    #[test]
    fn reads_are_bounded_in_number_and_in_time() {
        let (mut clipboard, mut watch, start) = copied_secret_behind_unreadable_reads(u32::MAX);
        let before = Instant::now();
        let _ = watch.tick(&mut clipboard, start + CLEAR_AFTER);
        let took = before.elapsed();
        // Two looks (before and after the clear), each READ_ATTEMPTS reads with a pause
        // between them.
        assert_eq!(
            u32::MAX - clipboard.unreadable_reads,
            2 * READ_ATTEMPTS,
            "(reads): expected {READ_ATTEMPTS} per look"
        );
        assert!(took < Duration::from_secs(1), "(reads): expected under 1 s | received: {took:?}");
    }

    #[test]
    fn a_clipboard_is_ready_unless_it_says_otherwise() {
        assert_eq!(FakeClipboard::default().ready(), Ok(()));
    }

    #[test]
    fn a_fake_clipboard_fails_once_when_told_to() {
        let mut clipboard =
            FakeClipboard { fail_next: Some("no display".into()), ..FakeClipboard::default() };
        assert_eq!(clipboard.put("x", false), Err("no display".to_owned()));
        assert!(clipboard.put("x", false).is_ok());
    }

    /// Found in a live run: `vault get --copy` on X11 ended with arboard's "Clipboard was
    /// dropped very quickly after writing (4ms)" under `Cleared the clipboard.`
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_clipboard_written_a_moment_ago_waits_out_the_x11_handoff_before_it_drops() {
        let written = Instant::now();
        let at = |after_ms: u64| written + Duration::from_millis(after_ms);
        for (after_ms, wait_ms) in [(0, 110), (4, 106), (109, 1), (110, 0), (5_000, 0)] {
            assert_eq!(
                handoff_wait(Some(written), at(after_ms)),
                Duration::from_millis(wait_ms),
                "(dropped {after_ms} ms after the write): expected a wait of {wait_ms} ms"
            );
        }
        assert_eq!(
            handoff_wait(None, written),
            Duration::ZERO,
            "(nothing written): expected no wait"
        );
        // A clock that reads earlier than the write (it does not run backwards, but a made-up
        // one might) asks for the whole pause, not for a panic.
        assert_eq!(handoff_wait(Some(at(50)), written), X11_HANDOFF);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_clipboard_never_opened_or_never_written_drops_without_a_pause() {
        let started = Instant::now();
        drop(SystemClipboard::new());
        assert!(
            started.elapsed() < X11_HANDOFF,
            "(drop of an unused clipboard): expected no pause | received: {:?}",
            started.elapsed()
        );
    }

    /// On the real pasteboard of the macOS runner: a secret carries the concealed marker and
    /// is still recognised as this program's copy; plain text written after it carries no
    /// marker.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_sensitive_copy_is_concealed_on_macos_and_a_plain_one_is_not() {
        use super::concealed::CONCEALED_TYPE;
        use super::macos::pasteboard_types;

        let mut clipboard = SystemClipboard::new();
        let secret = clipboard
            .put("chaveiro concealed-type test", true)
            .unwrap_or_else(|error| panic!("(sensitive copy): {error}"));
        let after_secret = pasteboard_types();
        let held = clipboard.holding(&secret);
        clipboard
            .put("chaveiro plain-type test", false)
            .unwrap_or_else(|error| panic!("(plain copy): {error}"));
        let after_plain = pasteboard_types();
        let _ = clipboard.clear();

        assert!(
            after_secret.iter().any(|name| name == CONCEALED_TYPE),
            "(after a sensitive copy): expected {CONCEALED_TYPE} among the types | received: \
             {after_secret:?}"
        );
        assert_eq!(held, Holding::Ours, "(after a sensitive copy): expected the copy read back");
        assert!(
            !after_plain.iter().any(|name| name == CONCEALED_TYPE),
            "(after a plain copy): expected no {CONCEALED_TYPE} | received: {after_plain:?}"
        );
    }

    #[test]
    fn system_clipboard_hashes_with_a_key_of_its_own() {
        let one = SystemClipboard::new();
        assert_eq!(one.digest("hunter2"), one.digest("hunter2"));
        assert_ne!(one.digest("hunter2"), one.digest("hunter3"));
    }
}
