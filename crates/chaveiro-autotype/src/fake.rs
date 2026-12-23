// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows and a keyboard in memory, for tests.

use std::sync::{Mutex, MutexGuard, PoisonError};

use crate::{Desktop, Key, Keyboard, TargetWindow, TypedText, TypingError, Unavailable};

/// A desktop whose one window is scripted: when it has the keyboard, what is held down,
/// and what reaches it. A test keeps an `Arc` of it and reads what was typed.
#[derive(Debug, Default)]
pub struct FakeDesktop {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    unavailable: Option<Unavailable>,
    front: Option<TargetWindow>,
    /// The number of keys after which the window loses the keyboard; 0 is from the start.
    focus_lost_after: Option<usize>,
    modifiers_held: bool,
    process_replaced: bool,
    unmappable: bool,
    /// What the window received, a Tab as `\t`.
    received: String,
    keys: usize,
    brought_forward: Vec<u64>,
}

impl FakeDesktop {
    /// A desktop with `window` in front, which keeps the keyboard.
    #[must_use]
    pub fn with_front(window: TargetWindow) -> Self {
        let desktop = Self::default();
        desktop.state().front = Some(window);
        desktop
    }

    /// A desktop that offers no typing, for this reason.
    #[must_use]
    pub fn unsupported(reason: Unavailable) -> Self {
        let desktop = Self::default();
        desktop.state().unavailable = Some(reason);
        desktop
    }

    /// Takes the keyboard from the window after it received `keys` keys.
    pub fn lose_focus_after(&self, keys: usize) {
        self.state().focus_lost_after = Some(keys);
    }

    /// Holds a modifier down, or lets it go.
    pub fn hold_modifier(&self, held: bool) {
        self.state().modifiers_held = held;
    }

    /// Makes the process behind the window another one with the same number.
    pub fn replace_process(&self) {
        self.state().process_replaced = true;
    }

    /// Makes the keyboard unable to type the text.
    pub fn refuse_characters(&self) {
        self.state().unmappable = true;
    }

    /// What the window received, a Tab as `\t`.
    #[must_use]
    pub fn received(&self) -> String {
        self.state().received.clone()
    }

    /// The windows asked forward, by id, oldest first.
    #[must_use]
    pub fn brought_forward(&self) -> Vec<u64> {
        self.state().brought_forward.clone()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Desktop for FakeDesktop {
    fn unavailable(&self) -> Option<Unavailable> {
        self.state().unavailable
    }

    fn front_window(&self) -> Option<TargetWindow> {
        self.state().front.clone()
    }

    fn bring_forward(&self, target: &TargetWindow) {
        self.state().brought_forward.push(target.id);
    }

    fn has_focus(&self, target: &TargetWindow) -> bool {
        let state = self.state();
        let lost = state.focus_lost_after.is_some_and(|after| state.keys >= after);
        !lost
            && state
                .front
                .as_ref()
                .is_some_and(|front| (front.id, front.pid) == (target.id, target.pid))
    }

    fn same_process(&self, _target: &TargetWindow) -> bool {
        !self.state().process_replaced
    }

    fn modifiers_held(&self) -> bool {
        self.state().modifiers_held
    }

    fn keyboard(&self, _text: &TypedText) -> Result<Box<dyn Keyboard + '_>, TypingError> {
        if self.state().unmappable {
            return Err(TypingError::Unmappable);
        }
        Ok(Box::new(FakeKeyboard(self)))
    }
}

struct FakeKeyboard<'desktop>(&'desktop FakeDesktop);

impl Keyboard for FakeKeyboard<'_> {
    fn press(&mut self, key: Key) -> Result<(), String> {
        let mut state = self.0.state();
        state.keys += 1;
        state.received.push(match key {
            Key::Character(character) => character,
            Key::Tab => '\t',
        });
        Ok(())
    }
}
