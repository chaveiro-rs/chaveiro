// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS secure event input for the secret fields of a window, shared by the window and the
//! dialog. Each secret field reports through a `secret-typing(bool)` callback when it gains
//! or loses the keyboard, and beats while it has it; the window's winit `Focused` events say
//! whether it is the active one. See [`chaveiro_platform::secure_input`].

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Instant;

use chaveiro_platform::secure_input::{HEARTBEAT, SecureEventInput, SecureInput};
use slint::{Timer, TimerMode};

/// The handler of the window's `secret-typing` callback, for `input`.
pub(crate) fn secret_typing_handler<S: SecureEventInput + 'static>(
    input: &Rc<RefCell<SecureInput<S>>>,
) -> impl Fn(bool) + 'static {
    let input = Rc::clone(input);
    move |focused| input.borrow_mut().field_focus(focused, Instant::now())
}

/// The handler of the window becoming (`true`) or stopping being (`false`) the active one,
/// which winit reports as `WindowEvent::Focused`, for `input`.
pub(crate) fn window_activity_handler<S: SecureEventInput + 'static>(
    input: &Rc<RefCell<SecureInput<S>>>,
) -> impl Fn(bool) + 'static {
    let input = Rc::clone(input);
    move |active| input.borrow_mut().window_active(active)
}

/// Starts the timer that turns secure input off once a field that had the keyboard stops
/// beating: it went away with the keyboard. The timer runs while it is kept.
pub(crate) fn watch_for_gone_fields<S: SecureEventInput + 'static>(
    input: &Rc<RefCell<SecureInput<S>>>,
) -> Timer {
    let timer = Timer::default();
    let input = Rc::clone(input);
    timer.start(TimerMode::Repeated, HEARTBEAT, move || input.borrow_mut().check(Instant::now()));
    timer
}

/// Counts what the system was asked: a named fake of `EnableSecureEventInput` and
/// `DisableSecureEventInput` for the tests of both windows.
#[cfg(test)]
#[derive(Debug, Default, Clone)]
pub(crate) struct CountingSecureEventInput {
    /// Enables, then disables.
    pub(crate) counts: Rc<RefCell<(u32, u32)>>,
}

#[cfg(test)]
impl SecureEventInput for CountingSecureEventInput {
    fn enable(&mut self) {
        self.counts.borrow_mut().0 += 1;
    }

    fn disable(&mut self) {
        self.counts.borrow_mut().1 += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handler_turns_secure_input_on_with_the_field_and_off_with_it() {
        let system = CountingSecureEventInput::default();
        let input = Rc::new(RefCell::new(SecureInput::new(system.clone())));
        window_activity_handler(&input)(true);
        let handler = secret_typing_handler(&input);
        handler(true);
        handler(true);
        assert!(input.borrow().is_on(), "(field focused, then a beat): expected on");
        handler(false);
        assert!(!input.borrow().is_on(), "(field blurred): expected off");
        let counts = *system.counts.borrow();
        assert_eq!(counts, (1, 1), "(enables, disables): expected (1, 1) | received: {counts:?}");
    }

    #[test]
    fn the_activity_handler_turns_secure_input_off_and_on_with_the_window() {
        let system = CountingSecureEventInput::default();
        let input = Rc::new(RefCell::new(SecureInput::new(system.clone())));
        let activity = window_activity_handler(&input);
        secret_typing_handler(&input)(true);
        assert!(!input.borrow().is_on(), "(field focused, window not active yet): expected off");
        activity(true);
        assert!(input.borrow().is_on(), "(window activated): expected on");
        activity(false);
        assert!(!input.borrow().is_on(), "(window deactivated): expected off");
        let counts = *system.counts.borrow();
        assert_eq!(counts, (1, 1), "(enables, disables): expected (1, 1) | received: {counts:?}");
    }
}
