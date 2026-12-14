// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS secure event input while a secret is typed.
//!
//! `EnableSecureEventInput` keeps keystrokes from reaching other processes' event taps, the
//! way a key logger running as the user reads them, for as long as it is on. Apple asks that
//! it be on only while a password field has the keyboard: it also stops legitimate tools
//! (text expanders, global shortcuts) for the whole session. The calls are counted per
//! process, so every enable needs exactly one disable.
//!
//! [`SecureInput`] keeps that balance. A secret field reports when it gains and loses the
//! keyboard, and while it has it, beats every [`HEARTBEAT`]. Slint reports nothing when a
//! focused field is destroyed (a form closing, the dialog turning to Windows Hello), so
//! beats that stop for [`STALE_AFTER`] count as the field losing the keyboard; the program
//! calls [`SecureInput::check`] on a timer to notice.
//!
//! A field that has the keyboard is not enough: a window that opens in the background
//! focuses its field all the same, and the user is typing into another program. The program
//! also reports whether the window is the active one ([`SecureInput::window_active`]), and
//! secure input is on only while both hold. A window starts out inactive until the system
//! says otherwise. A [`SecureInput`] that is released or dropped disables what it enabled,
//! and macOS turns it off for a process that ends.
//!
//! Elsewhere [`SystemSecureEventInput`] does nothing: Windows and Linux have no such switch.

use std::time::{Duration, Instant};

/// How often a secret field that has the keyboard says so.
pub const HEARTBEAT: Duration = Duration::from_millis(250);

/// How long without a beat before a field counts as gone: three beats missed.
pub const STALE_AFTER: Duration = Duration::from_millis(750);

/// The system's switch for secure event input.
pub trait SecureEventInput {
    /// Turns it on, once more.
    fn enable(&mut self);
    /// Turns off one earlier [`SecureEventInput::enable`].
    fn disable(&mut self);
}

/// `EnableSecureEventInput` and `DisableSecureEventInput` on macOS; nothing elsewhere.
#[derive(Debug, Default)]
pub struct SystemSecureEventInput;

impl SecureEventInput for SystemSecureEventInput {
    fn enable(&mut self) {
        #[cfg(target_os = "macos")]
        macos::enable();
    }

    fn disable(&mut self) {
        #[cfg(target_os = "macos")]
        macos::disable();
    }
}

/// Secure event input that follows the secret fields of one window.
#[derive(Debug)]
pub struct SecureInput<S: SecureEventInput = SystemSecureEventInput> {
    system: S,
    /// When a secret field last said it has the keyboard; `None` while none has.
    last_beat: Option<Instant>,
    /// Whether the window is the active one, as the system last said.
    window_active: bool,
    /// Whether this asked the system for secure event input and has not turned it off
    /// since: exactly while a field has the keyboard and the window is active.
    enabled: bool,
}

impl Default for SecureInput {
    fn default() -> Self {
        Self::new(SystemSecureEventInput)
    }
}

impl<S: SecureEventInput> SecureInput<S> {
    /// Off, in a window that is not active yet, until a secret field takes the keyboard
    /// and the window becomes the active one.
    pub const fn new(system: S) -> Self {
        Self { system, last_beat: None, window_active: false, enabled: false }
    }

    /// Whether secure event input is on for this window.
    #[must_use]
    pub const fn is_on(&self) -> bool {
        self.enabled
    }

    /// A secret field gained (`true`) or lost (`false`) the keyboard at `now`, or, with
    /// `true`, still has it. A field that loses the keyboard just after another one gained
    /// it turns secure input off until the next beat of the one that has it.
    pub fn field_focus(&mut self, focused: bool, now: Instant) {
        self.last_beat = focused.then_some(now);
        self.follow();
    }

    /// The window became (`true`) or stopped being (`false`) the active one.
    pub fn window_active(&mut self, active: bool) {
        self.window_active = active;
        self.follow();
    }

    /// Turns secure input off when no field has beaten for [`STALE_AFTER`] before `now`.
    pub fn check(&mut self, now: Instant) {
        if self.last_beat.is_some_and(|beat| now.saturating_duration_since(beat) >= STALE_AFTER) {
            self.last_beat = None;
            self.follow();
        }
    }

    /// Turns secure input off, if it is on: the window closed or the answer was given.
    pub fn release(&mut self) {
        self.last_beat = None;
        self.follow();
    }

    /// Enables or disables secure event input once, when what it should be changed.
    fn follow(&mut self) {
        let wanted = self.window_active && self.last_beat.is_some();
        if wanted != self.enabled {
            if wanted {
                self.system.enable();
            } else {
                self.system.disable();
            }
            self.enabled = wanted;
        }
    }
}

impl<S: SecureEventInput> Drop for SecureInput<S> {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(target_os = "macos")]
mod macos {
    #![allow(unsafe_code)]

    /// `OSStatus`: both calls return `noErr`, and nothing a caller could act on otherwise.
    type OsStatus = i32;

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn EnableSecureEventInput() -> OsStatus;
        fn DisableSecureEventInput() -> OsStatus;
        #[cfg(test)]
        fn IsSecureEventInputEnabled() -> u8;
    }

    pub(super) fn enable() {
        // SAFETY: takes no arguments and only bumps the process's secure input count.
        let _ = unsafe { EnableSecureEventInput() };
    }

    pub(super) fn disable() {
        // SAFETY: takes no arguments and only lowers the process's secure input count.
        let _ = unsafe { DisableSecureEventInput() };
    }

    /// Whether secure event input is on in the session, from any process.
    #[cfg(test)]
    pub(super) fn is_enabled() -> bool {
        // SAFETY: takes no arguments and only reads the session's state.
        unsafe { IsSecureEventInputEnabled() != 0 }
    }

    #[cfg(test)]
    mod tests {
        use super::super::{SecureEventInput, SystemSecureEventInput};
        use super::is_enabled;

        #[test]
        fn the_system_switch_turns_secure_input_on_and_back_off() {
            // A runner where another process holds secure input cannot tell ours apart.
            if is_enabled() {
                eprintln!("skipped: secure event input was already on in this session");
                return;
            }
            let mut system = SystemSecureEventInput;
            system.enable();
            let on = is_enabled();
            system.disable();
            let off = !is_enabled();
            assert!(on, "(after EnableSecureEventInput): expected IsSecureEventInputEnabled");
            assert!(off, "(after DisableSecureEventInput): expected it off again");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;

    /// What the system was asked, in order: `true` for an enable.
    #[derive(Debug, Default, Clone)]
    struct RecordingSecureEventInput {
        calls: Rc<RefCell<Vec<bool>>>,
    }

    impl SecureEventInput for RecordingSecureEventInput {
        fn enable(&mut self) {
            self.calls.borrow_mut().push(true);
        }

        fn disable(&mut self) {
            self.calls.borrow_mut().push(false);
        }
    }

    impl RecordingSecureEventInput {
        /// The calls so far, and whether every enable was followed by one disable before
        /// the next enable.
        fn balanced(&self) -> (Vec<bool>, bool) {
            let calls = self.calls.borrow().clone();
            let alternates =
                calls.iter().enumerate().all(|(index, &enable)| enable == index.is_multiple_of(2));
            let even = calls.len().is_multiple_of(2);
            (calls, alternates && even)
        }
    }

    /// A follower of a window that is the active one.
    fn follower() -> (SecureInput<RecordingSecureEventInput>, RecordingSecureEventInput, Instant) {
        let system = RecordingSecureEventInput::default();
        let mut input = SecureInput::new(system.clone());
        input.window_active(true);
        (input, system, Instant::now())
    }

    #[test]
    fn a_focused_field_in_a_window_never_active_leaves_secure_input_off() {
        let system = RecordingSecureEventInput::default();
        let mut input = SecureInput::new(system.clone());
        let start = Instant::now();
        // A dialog opened in the background: its field takes the keyboard at init and beats.
        input.field_focus(true, start);
        input.field_focus(true, start + HEARTBEAT);
        assert!(!input.is_on(), "(field focused, window never active): expected off");
        input.window_active(true);
        assert!(input.is_on(), "(window activated with the field focused): expected on");
        input.release();
        let (calls, balanced) = system.balanced();
        assert_eq!(
            calls,
            [true, false],
            "(beats while inactive, activation, release): expected one enable, at activation, \
             and one disable | received: {calls:?}"
        );
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");
    }

    #[test]
    fn the_window_going_to_the_background_turns_secure_input_off_until_it_returns() {
        let (mut input, system, start) = follower();
        input.field_focus(true, start);
        input.window_active(false);
        assert!(!input.is_on(), "(window deactivated): expected off");
        // Beats that come before Slint takes the keyboard from the field change nothing.
        input.field_focus(true, start + HEARTBEAT);
        assert!(!input.is_on(), "(beat while inactive): expected still off");
        input.window_active(true);
        assert!(input.is_on(), "(window active again, field focused): expected on");
        drop(input);
        let (calls, balanced) = system.balanced();
        assert_eq!(calls, [true, false, true, false], "(off and on again): received {calls:?}");
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");
    }

    #[test]
    fn focus_and_blur_disable_once_for_each_enable() {
        let (mut input, system, start) = follower();
        input.field_focus(true, start);
        // Beats while the field has the keyboard enable nothing more.
        input.field_focus(true, start + HEARTBEAT);
        input.field_focus(true, start + HEARTBEAT * 2);
        assert!(input.is_on(), "(focused): expected secure input on");
        input.field_focus(false, start + HEARTBEAT * 3);
        input.field_focus(false, start + HEARTBEAT * 4);
        input.field_focus(true, start + HEARTBEAT * 5);
        input.release();
        input.release();
        let (calls, balanced) = system.balanced();
        assert_eq!(
            calls,
            [true, false, true, false],
            "(focus, beats, blur twice, focus, release twice): expected enable, disable, \
             enable, disable | received: {calls:?}"
        );
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");
    }

    #[test]
    fn a_field_destroyed_with_the_keyboard_is_noticed_when_its_beats_stop() {
        let (mut input, system, start) = follower();
        input.field_focus(true, start);
        input.check(start + STALE_AFTER - Duration::from_millis(1));
        assert!(input.is_on(), "(beat {STALE_AFTER:?} ago, less 1 ms): expected still on");
        input.check(start + STALE_AFTER);
        assert!(!input.is_on(), "(no beat for {STALE_AFTER:?}): expected off");
        input.check(start + STALE_AFTER * 2);
        let (calls, balanced) = system.balanced();
        assert_eq!(calls, [true, false], "(stale field, checked twice): received {calls:?}");
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");
    }

    #[test]
    fn dropping_the_follower_disables_what_it_enabled() {
        let (mut input, system, start) = follower();
        input.field_focus(true, start);
        drop(input);
        let (calls, balanced) = system.balanced();
        assert_eq!(calls, [true, false], "(dropped while on): received {calls:?}");
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");

        let (input, system, _) = follower();
        drop(input);
        assert_eq!(
            system.balanced().0,
            Vec::<bool>::new(),
            "(dropped while off): expected no call"
        );
    }

    #[test]
    fn a_blur_after_the_next_field_took_the_keyboard_is_mended_by_its_next_beat() {
        // Two secret fields, the keyboard moving from one to the other: Slint may report the
        // new field's focus before the old field's blur.
        let (mut input, system, start) = follower();
        input.field_focus(true, start);
        input.field_focus(true, start + Duration::from_millis(10));
        input.field_focus(false, start + Duration::from_millis(11));
        assert!(!input.is_on(), "(blur reported last): expected off until the next beat");
        input.field_focus(true, start + HEARTBEAT);
        assert!(input.is_on(), "(next beat of the focused field): expected on again");
        input.release();
        let (calls, balanced) = system.balanced();
        assert!(balanced, "(calls {calls:?}): expected one disable per enable");
    }
}
