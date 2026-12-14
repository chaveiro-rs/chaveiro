// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS secure event input for the secret fields of a window, shared by the window and the
//! dialog. Each secret field reports through a `secret-typing(bool)` callback when it gains
//! or loses the keyboard, and beats while it has it; see
//! [`chaveiro_platform::secure_input`].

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Counts what the system was asked.
    #[derive(Debug, Default, Clone)]
    struct CountingSecureEventInput {
        counts: Rc<RefCell<(u32, u32)>>,
    }

    impl SecureEventInput for CountingSecureEventInput {
        fn enable(&mut self) {
            self.counts.borrow_mut().0 += 1;
        }

        fn disable(&mut self) {
            self.counts.borrow_mut().1 += 1;
        }
    }

    #[test]
    fn the_handler_turns_secure_input_on_with_the_field_and_off_with_it() {
        let system = CountingSecureEventInput::default();
        let input = Rc::new(RefCell::new(SecureInput::new(system.clone())));
        let handler = secret_typing_handler(&input);
        handler(true);
        handler(true);
        assert!(input.borrow().is_on(), "(field focused, then a beat): expected on");
        handler(false);
        assert!(!input.borrow().is_on(), "(field blurred): expected off");
        let counts = *system.counts.borrow();
        assert_eq!(counts, (1, 1), "(enables, disables): expected (1, 1) | received: {counts:?}");
    }
}
