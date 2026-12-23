// SPDX-License-Identifier: GPL-3.0-or-later

//! The system-wide shortcut that opens the window on its search field.
//!
//! The window takes it, not the agent: it is the window the shortcut shows, the Settings
//! page says when it cannot be had, and the process that holds the keys then opens no
//! connection to the display server. It works while the window runs, hidden in the tray
//! included.
//!
//! The window in front at a press is noted before the window comes forward, for
//! auto-type.
//!
//! Windows, X11 and macOS go through `global-hotkey` (`RegisterHotKey`, a passive key grab
//! and `RegisterEventHotKey`); Wayland has no grab, so it goes through the desktop portal.

use std::sync::Arc;

use chaveiro_autotype::Desktop;
use chaveiro_core::shortcut::Shortcut;

use crate::worker::{Event, EventSink};

#[cfg(all(unix, not(target_vendor = "apple")))]
mod portal;

/// Why the shortcut could not be had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutError {
    /// Another program holds it. It may let go, so it is asked for again.
    Taken,
    /// This desktop offers no system-wide shortcuts.
    Unsupported,
    /// The system refused, in its words.
    Failed(String),
}

/// Holds at most one shortcut. Its presses, and whether it could be had, come back as
/// [`Event::ShortcutPressed`] and [`Event::ShortcutHeld`].
pub trait GlobalShortcut {
    /// Lets go of the shortcut held, and asks for `wanted`.
    fn set(&mut self, wanted: Option<Shortcut>);
}

/// Whether the shortcut goes through the desktop's portal: under Wayland.
#[must_use]
pub fn over_portal() -> bool {
    // An X grab under Wayland hears the keys of X programs alone.
    cfg!(all(unix, not(target_vendor = "apple"))) && std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// The system's shortcuts.
pub struct SystemShortcut {
    sink: EventSink,
    held: Option<Held>,
}

enum Held {
    /// The registration ends when this is dropped.
    Grab(#[allow(dead_code)] global_hotkey::GlobalHotKeyManager),
    #[cfg(all(unix, not(target_vendor = "apple")))]
    Portal(#[allow(dead_code)] portal::Binding),
}

impl SystemShortcut {
    /// Reports to `sink`, with the window `desktop` says is in front at each press.
    pub fn new(sink: EventSink, desktop: Arc<dyn Desktop>) -> Self {
        let pressed = Arc::clone(&sink);
        // Set once for the process, before the first registration.
        global_hotkey::GlobalHotKeyEvent::set_event_handler(Some(
            move |event: global_hotkey::GlobalHotKeyEvent| {
                if event.state == global_hotkey::HotKeyState::Pressed {
                    pressed(Event::ShortcutPressed { front: desktop.front_window() });
                }
            },
        ));
        Self { sink, held: None }
    }

    fn grab(shortcut: Shortcut) -> Result<Held, ShortcutError> {
        let hotkey = hotkey_of(shortcut)?;
        let manager = global_hotkey::GlobalHotKeyManager::new()
            .map_err(|error| ShortcutError::Failed(error.to_string()))?;
        match manager.register(hotkey) {
            Ok(()) => Ok(Held::Grab(manager)),
            Err(global_hotkey::Error::AlreadyRegistered(_)) => Err(ShortcutError::Taken),
            Err(error) => Err(ShortcutError::Failed(error.to_string())),
        }
    }
}

/// The shortcut as `global-hotkey` reads it.
fn hotkey_of(shortcut: Shortcut) -> Result<global_hotkey::hotkey::HotKey, ShortcutError> {
    shortcut
        .to_string()
        .parse()
        .map_err(|error| ShortcutError::Failed(format!("({shortcut}): {error}")))
}

impl GlobalShortcut for SystemShortcut {
    fn set(&mut self, wanted: Option<Shortcut>) {
        self.held = None;
        let Some(shortcut) = wanted else { return };
        #[cfg(all(unix, not(target_vendor = "apple")))]
        {
            if over_portal() {
                self.held = Some(Held::Portal(portal::Binding::new(shortcut, &self.sink)));
                return;
            }
            // Without a display `global-hotkey` reports success and grabs nothing.
            if std::env::var_os("DISPLAY").is_none() {
                (self.sink)(Event::ShortcutHeld {
                    shortcut,
                    outcome: Err(ShortcutError::Unsupported),
                });
                return;
            }
        }
        let outcome = Self::grab(shortcut).map(|held| self.held = Some(held));
        (self.sink)(Event::ShortcutHeld { shortcut, outcome });
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_core::shortcut::{Shortcut, ShortcutKey};

    use super::hotkey_of;

    #[test]
    fn every_shortcut_the_file_may_name_is_one_the_system_can_be_asked_for() {
        let keys = ('A'..='Z')
            .chain('0'..='9')
            .map(ShortcutKey::Character)
            .chain((1..=12).map(ShortcutKey::Function))
            .chain([ShortcutKey::Space]);
        for key in keys {
            let shortcut = Shortcut { ctrl: true, alt: true, shift: true, meta: true, key };
            let hotkey = hotkey_of(shortcut);
            assert!(hotkey.is_ok(), "(shortcut {shortcut}): received: {hotkey:?}");
        }
    }
}
