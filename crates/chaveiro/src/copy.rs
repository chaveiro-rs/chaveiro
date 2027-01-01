// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro vault get --copy`: a field on the clipboard instead of on standard output.
//!
//! The copy is made as the window makes it (see [`chaveiro_clipboard`]): a secret carries
//! the hints that keep it out of clipboard history where the system has them, and it is
//! taken off again after `clipboard_clear`, unless something else was copied since.
//!
//! What keeps the clearing honest is that this process stays: a secret is copied, and the
//! command waits until the time is up, clears the clipboard and exits. A command that
//! returned at once would leave nobody to clear it, and on X11 nobody to serve it: the
//! selection lives in the process that copied it. So `--copy` guarantees the same on every
//! system, with the same limit. The secret is off the clipboard when the command ends,
//! whether it ran out its time, was interrupted (Ctrl+C, a closed terminal, `kill`) or the
//! clipboard was copied over. A process that is killed without being asked (`kill -9`,
//! `taskkill /f`, a power cut) clears nothing: on Windows the secret then stays until
//! something else is copied, on X11 it goes with the process.

use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_clipboard::{CLEAR_AFTER, ClearOutcome, ClipboardWatch, SecretClipboard};
use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;

use crate::run::{FieldToCopy, is_plain_field};

/// What the guard holds until it is released: the clipboard and the secret on it.
struct Held {
    clipboard: Box<dyn SecretClipboard + Send>,
    watch: ClipboardWatch,
}

/// The clipboard of this command and the secret put on it, which a thread other than the
/// one that copied may take off: the one that hears Ctrl+C.
#[derive(Clone)]
pub struct CopyGuard(Arc<Mutex<Option<Held>>>);

impl CopyGuard {
    /// A guard over `clipboard`, with nothing copied yet.
    #[must_use]
    pub fn new(clipboard: Box<dyn SecretClipboard + Send>) -> Self {
        Self(Arc::new(Mutex::new(Some(Held { clipboard, watch: ClipboardWatch::new() }))))
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Option<Held>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the clipboard can be reached, which a secret has to know before it is taken
    /// out of the vault: without a display there is nowhere to put it.
    ///
    /// # Errors
    ///
    /// The clipboard's own message.
    pub fn check_ready(&self) -> Result<(), String> {
        self.held().as_mut().map_or_else(Self::released, |held| held.clipboard.ready())
    }

    fn released<T>() -> Result<T, String> {
        Err("(clipboard): expected it still held | received: released".to_owned())
    }

    /// Puts `text` on the clipboard. A secret (`sensitive`) is remembered as `label`, to be
    /// taken off `keep_for` after `now`.
    fn put(
        &self,
        text: &str,
        sensitive: bool,
        label: &str,
        keep_for: Duration,
        now: Instant,
    ) -> Result<(), String> {
        let mut held = self.held();
        let Some(held) = held.as_mut() else { return Self::released() };
        let mark = held.clipboard.put(text, sensitive)?;
        if sensitive {
            held.watch.copied(mark, label, now, keep_for);
        } else {
            held.watch.forget();
        }
        Ok(())
    }

    /// Clears the clipboard if the time has come and it still holds the secret.
    fn tick(&self, now: Instant) -> ClearOutcome {
        self.held()
            .as_mut()
            .map_or(ClearOutcome::NotYet, |held| held.watch.tick(held.clipboard.as_mut(), now))
    }

    /// When the secret has to go.
    fn deadline(&self) -> Option<Instant> {
        self.held().as_ref().and_then(|held| held.watch.deadline())
    }

    /// Takes the secret off the clipboard now if it is still there, whatever the time: the
    /// command is ending. [`ClearOutcome::NotYet`] when nothing is waiting to be cleared.
    pub fn clear_now(&self) -> ClearOutcome {
        self.held()
            .as_mut()
            .map_or(ClearOutcome::NotYet, |held| held.watch.clear_now(held.clipboard.as_mut()))
    }

    /// Lets go of the clipboard, so that what the system does when a program that copied
    /// ends (on X11, handing the content to a clipboard manager) happens now and not never.
    pub fn release(&self) {
        drop(self.held().take());
    }
}

/// What this command knows of the time, so that waiting can be tested without it.
pub trait Time {
    /// Now.
    fn now(&self) -> Instant;
    /// Waits `time`.
    fn pause(&mut self, time: Duration);
}

/// The system's clock.
pub struct RealTime;

impl Time for RealTime {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn pause(&mut self, time: Duration) {
        thread::sleep(time);
    }
}

/// How long the clipboard keeps a secret: the agent's `clipboard_clear` in seconds, 30 when
/// it does not say, and at least a second, since a copy cleared at once could not be pasted.
#[must_use]
pub fn keep_for(configured_seconds: Option<u64>) -> Duration {
    configured_seconds.map_or(CLEAR_AFTER, |seconds| Duration::from_secs(seconds.max(1)))
}

/// Puts the field `fetched` on the clipboard of `guard`. A secret then stays until the
/// agent's `clipboard_clear` is up, and the command waits for that; a field that is not
/// secret is copied as it is and left.
///
/// What the user is told goes to `notice`, never to standard output.
///
/// # Errors
///
/// The clipboard could not be written, or could not be emptied when the time came; the
/// message says why. A secret may still be on the clipboard then.
pub fn copy_field(
    guard: &CopyGuard,
    fetched: &FieldToCopy,
    notice: &mut dyn FnMut(&str),
    time: &mut dyn Time,
) -> Result<(), String> {
    let (label, item) = (fetched.field.field.as_str(), fetched.field.item.as_str());
    let secret = !is_plain_field(label);
    let keep = keep_for(fetched.keep_for_seconds);
    let copied = guard.put(fetched.field.value(), secret, label, keep, time.now());
    let (label, item) = (&without_disguises(label), &without_disguises(item));
    let waited = copied.and_then(|()| {
        // Whole sentences, with the field as the vault names it: a translation orders the
        // field and the item as its grammar needs.
        if !secret {
            notice(&tr!("Copied the {field} of {item}.", field = label, item = item));
            return Ok(());
        }
        notice(&tr!(
            "Copied the {field} of {item}. It leaves the clipboard in {seconds} s: this command \
             waits until then, and Ctrl+C takes it off now.",
            field = label,
            item = item,
            seconds = keep.as_secs()
        ));
        wait_and_clear(guard, notice, time)
    });
    guard.release();
    waited
}

/// What the command says when it emptied the clipboard but a look afterwards did not
/// confirm it. `reason` is the clipboard's own diagnostic, which stays as it came.
#[must_use]
pub fn unconfirmed_clear_notice(reason: &str) -> String {
    tr!("Cleared the clipboard but could not confirm it: {reason}", reason = reason)
}

/// Waits for the secret on `guard` to be due and takes it off.
fn wait_and_clear(
    guard: &CopyGuard,
    notice: &mut dyn FnMut(&str),
    time: &mut dyn Time,
) -> Result<(), String> {
    loop {
        let now = time.now();
        match guard.tick(now) {
            ClearOutcome::NotYet => match guard.deadline() {
                Some(deadline) => time.pause(deadline.saturating_duration_since(now)),
                // Taken off by the thread that heard Ctrl+C.
                None => return Ok(()),
            },
            ClearOutcome::Cleared => {
                notice(tr!("Cleared the clipboard."));
                return Ok(());
            }
            ClearOutcome::Replaced => {
                notice(tr!("Something else was copied since: the clipboard was left alone."));
                return Ok(());
            }
            ClearOutcome::Failed(message) => return Err(message),
            ClearOutcome::Unconfirmed(message) => {
                notice(&unconfirmed_clear_notice(&message));
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_clipboard::{ClipboardMark, FakeClipboard, Holding};
    use chaveiro_proto::{SecretText, VaultFieldValue};

    use super::*;
    use crate::run::ReleasedField;

    /// The fake clipboard, shared so that a test can look at it while the guard owns one.
    #[derive(Clone, Default)]
    struct SharedFakeClipboard(Arc<Mutex<FakeClipboard>>);

    impl SharedFakeClipboard {
        fn fake(&self) -> std::sync::MutexGuard<'_, FakeClipboard> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    impl SecretClipboard for SharedFakeClipboard {
        fn put(&mut self, text: &str, sensitive: bool) -> Result<ClipboardMark, String> {
            self.fake().put(text, sensitive)
        }

        fn holding(&mut self, mark: &ClipboardMark) -> Holding {
            self.fake().holding(mark)
        }

        fn clear(&mut self) -> Result<(), String> {
            self.fake().clear()
        }
    }

    /// A clock the test moves: pausing is moving it. `at_first_pause` runs once, as the
    /// first pause begins, for what happens to the clipboard while the command waits.
    struct ManualTime {
        now: Instant,
        pauses: Vec<Duration>,
        at_first_pause: Option<Box<dyn FnOnce()>>,
    }

    impl ManualTime {
        fn new() -> Self {
            Self { now: Instant::now(), pauses: Vec::new(), at_first_pause: None }
        }
    }

    impl Time for ManualTime {
        fn now(&self) -> Instant {
            self.now
        }

        fn pause(&mut self, time: Duration) {
            if let Some(act) = self.at_first_pause.take() {
                act();
            }
            self.pauses.push(time);
            self.now += time;
        }
    }

    fn fetched(field: &str, value: &str, keep_for_seconds: Option<u64>) -> FieldToCopy {
        FieldToCopy {
            field: ReleasedField::pin(VaultFieldValue {
                item: "GitHub".into(),
                item_id: "0b9c1a6e".into(),
                field: field.into(),
                value: SecretText::new(value.into()),
                seconds_remaining: None,
            }),
            keep_for_seconds,
        }
    }

    fn guard_over(clipboard: &SharedFakeClipboard) -> CopyGuard {
        CopyGuard::new(Box::new(clipboard.clone()))
    }

    #[test]
    fn a_secret_is_copied_hinted_and_cleared_when_its_time_is_up() {
        let clipboard = SharedFakeClipboard::default();
        let mut time = ManualTime::new();
        let mut notices = Vec::new();

        let result = copy_field(
            &guard_over(&clipboard),
            &fetched("password", "hunter2", Some(45)),
            &mut |text| notices.push(text.to_owned()),
            &mut time,
        );

        assert_eq!(result, Ok(()));
        assert!(
            clipboard.fake().sensitive,
            "(copy): expected the sensitive-content hints on a password"
        );
        assert_eq!(clipboard.fake().text, None, "(clipboard): expected the secret cleared");
        assert_eq!(time.pauses, [Duration::from_secs(45)], "(wait): expected one wait of 45 s");
        assert_eq!(
            notices,
            [
                "Copied the password of GitHub. It leaves the clipboard in 45 s: this command \
                 waits until then, and Ctrl+C takes it off now.",
                "Cleared the clipboard.",
            ]
        );
    }

    #[test]
    fn the_notices_of_a_copy_come_in_portuguese_with_the_same_facts() {
        use chaveiro_i18n::{Language, with_language};

        let clipboard = SharedFakeClipboard::default();
        let mut time = ManualTime::new();
        let mut notices = Vec::new();

        with_language(Language::BrazilianPortuguese, || {
            copy_field(
                &guard_over(&clipboard),
                &fetched("password", "hunter2", Some(45)),
                &mut |text| notices.push(text.to_owned()),
                &mut time,
            )
            .unwrap();
        });

        assert_eq!(
            notices,
            [
                "Copiado: password de GitHub. Ele sai da área de transferência em 45 s: este \
                 comando espera até lá, e Ctrl+C o retira agora.",
                "A área de transferência foi limpa.",
            ]
        );
        let unconfirmed = with_language(Language::BrazilianPortuguese, || {
            unconfirmed_clear_notice("(clipboard): expected it empty | received: unreadable")
        });
        assert_eq!(
            unconfirmed,
            "A área de transferência foi limpa, mas não foi possível confirmar: \
             (clipboard): expected it empty | received: unreadable",
            "(unconfirmed): expected the clipboard's diagnostic kept as it came"
        );
    }

    #[test]
    fn the_clipboard_keeps_a_secret_30_seconds_when_the_agent_does_not_say() {
        let clipboard = SharedFakeClipboard::default();
        let mut time = ManualTime::new();
        copy_field(
            &guard_over(&clipboard),
            &fetched("totp", "492039", None),
            &mut |_| {},
            &mut time,
        )
        .unwrap();
        assert_eq!(time.pauses, [CLEAR_AFTER]);
    }

    #[test]
    fn something_copied_while_waiting_is_left_alone() {
        let clipboard = SharedFakeClipboard::default();
        let mut time = ManualTime::new();
        let elsewhere = clipboard.clone();
        time.at_first_pause = Some(Box::new(move || elsewhere.fake().copied_elsewhere("a link")));
        let mut notices = Vec::new();

        copy_field(
            &guard_over(&clipboard),
            &fetched("password", "hunter2", Some(30)),
            &mut |text| notices.push(text.to_owned()),
            &mut time,
        )
        .unwrap();

        assert_eq!(clipboard.fake().text.as_deref(), Some("a link"));
        assert_eq!(
            notices.last().map(String::as_str),
            Some("Something else was copied since: the clipboard was left alone.")
        );
    }

    #[test]
    fn a_field_that_is_not_secret_is_copied_plain_and_not_waited_for() {
        for field in ["username", "uri", "public-key", "fingerprint"] {
            let clipboard = SharedFakeClipboard::default();
            let mut time = ManualTime::new();
            let mut notices = Vec::new();

            copy_field(
                &guard_over(&clipboard),
                &fetched(field, "ana", Some(30)),
                &mut |text| notices.push(text.to_owned()),
                &mut time,
            )
            .unwrap();

            assert_eq!(
                clipboard.fake().text.as_deref(),
                Some("ana"),
                "({field}): expected it kept"
            );
            assert!(!clipboard.fake().sensitive, "({field}): expected no sensitive-content hints");
            assert!(
                time.pauses.is_empty(),
                "({field}): expected no wait | received: {:?}",
                time.pauses
            );
            assert_eq!(notices, [format!("Copied the {field} of GitHub.")]);
        }
    }

    #[test]
    fn a_clipboard_that_cannot_be_written_is_an_error_and_nothing_is_waited_for() {
        let clipboard = SharedFakeClipboard::default();
        clipboard.fake().fail_next =
            Some("(clipboard): expected it to open | received: no display".into());
        let mut time = ManualTime::new();

        let result = copy_field(
            &guard_over(&clipboard),
            &fetched("password", "hunter2", Some(30)),
            &mut |_| {},
            &mut time,
        );

        assert_eq!(
            result,
            Err("(clipboard): expected it to open | received: no display".to_owned())
        );
        assert!(time.pauses.is_empty());
    }

    /// A clipboard that holds what it is given and cannot be emptied.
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
    fn a_secret_that_cannot_be_cleared_is_an_error() {
        let guard = CopyGuard::new(Box::new(StuckClipboard));
        let result = copy_field(
            &guard,
            &fetched("password", "hunter2", Some(1)),
            &mut |_| {},
            &mut ManualTime::new(),
        );
        assert_eq!(result, Err("(clipboard): expected to empty it | received: busy".to_owned()));
    }

    #[test]
    fn an_interrupt_takes_the_secret_off_at_once_and_the_wait_ends() {
        let clipboard = SharedFakeClipboard::default();
        let guard = guard_over(&clipboard);
        let mut time = ManualTime::new();
        // The thread that hears Ctrl+C holds a clone of the guard.
        let interrupt = guard.clone();
        let interrupted = clipboard.clone();
        time.at_first_pause = Some(Box::new(move || {
            assert_eq!(interrupt.clear_now(), ClearOutcome::Cleared);
            assert_eq!(interrupted.fake().text, None, "(clipboard): expected the secret gone");
        }));

        let result =
            copy_field(&guard, &fetched("password", "hunter2", Some(30)), &mut |_| {}, &mut time);

        assert_eq!(result, Ok(()));
        assert_eq!(clipboard.fake().text, None);
        assert_eq!(guard.clear_now(), ClearOutcome::NotYet, "(guard): expected nothing left");
    }

    #[test]
    fn an_interrupt_with_nothing_copied_clears_nothing() {
        let clipboard = SharedFakeClipboard::default();
        clipboard.fake().copied_elsewhere("my own link");
        assert_eq!(guard_over(&clipboard).clear_now(), ClearOutcome::NotYet);
        assert_eq!(clipboard.fake().text.as_deref(), Some("my own link"));
    }

    #[test]
    fn a_released_guard_copies_nothing() {
        let clipboard = SharedFakeClipboard::default();
        let guard = guard_over(&clipboard);
        guard.release();
        let result = copy_field(
            &guard,
            &fetched("password", "hunter2", None),
            &mut |_| {},
            &mut ManualTime::new(),
        );
        assert_eq!(
            result,
            Err("(clipboard): expected it still held | received: released".to_owned())
        );
        assert_eq!(guard.check_ready(), result);
        assert_eq!(clipboard.fake().text, None);
    }

    /// A clipboard that cannot be reached, as on a machine without a display.
    struct ClipboardWithoutDisplay;

    impl SecretClipboard for ClipboardWithoutDisplay {
        fn ready(&mut self) -> Result<(), String> {
            Err("(clipboard): expected it to open | received: no display".to_owned())
        }

        fn put(&mut self, _: &str, _: bool) -> Result<ClipboardMark, String> {
            self.ready().map(|()| ClipboardMark { sequence: None, digest: 0 })
        }

        fn holding(&mut self, _: &ClipboardMark) -> Holding {
            Holding::Unreadable
        }

        fn clear(&mut self) -> Result<(), String> {
            self.ready()
        }
    }

    #[test]
    fn a_clipboard_is_checked_before_anything_is_taken_out_of_the_vault() {
        assert_eq!(guard_over(&SharedFakeClipboard::default()).check_ready(), Ok(()));
        assert_eq!(
            CopyGuard::new(Box::new(ClipboardWithoutDisplay)).check_ready(),
            Err("(clipboard): expected it to open | received: no display".to_owned())
        );
    }

    #[test]
    fn the_time_a_secret_stays_is_the_configured_one_but_never_less_than_a_second() {
        assert_eq!(keep_for(None), Duration::from_secs(30));
        assert_eq!(keep_for(Some(45)), Duration::from_secs(45));
        assert_eq!(keep_for(Some(0)), Duration::from_secs(1));
    }

    #[test]
    fn the_system_clock_moves_forward_when_it_waits() {
        let mut time = RealTime;
        let before = time.now();
        time.pause(Duration::from_millis(5));
        assert!(time.now() >= before + Duration::from_millis(5));
    }
}
