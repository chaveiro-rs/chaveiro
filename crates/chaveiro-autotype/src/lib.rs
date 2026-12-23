// SPDX-License-Identifier: GPL-3.0-or-later

//! Typing a user name and a password into another program's window, as a keyboard would.
//!
//! [`Desktop`] is what a system offers: which window is in front, bringing one forward,
//! and keys. [`type_into`] is the one way to type, and holds the rules:
//!
//! - nothing is typed until the target window, by handle and process, has the keyboard and
//!   no modifier is held, each waited for a bounded time;
//! - both are checked again before every key, and typing stops for good at the first that
//!   fails;
//! - the keys are characters and Tab. There is no way to send Enter, and a value holding a
//!   control character, which would act as a key, is refused ([`TypedText`]).
//!
//! The check and the key that follows it are two calls: a window that takes the keyboard
//! between them gets that one key.
//!
//! - **Windows**: `GetForegroundWindow` and `SendInput` with `KEYEVENTF_UNICODE`. A window
//!   at a higher integrity level is refused, since Windows drops input to it silently.
//! - **X11**: `_NET_ACTIVE_WINDOW`, the input focus and XTEST. Characters the keymap lacks
//!   get spare keycodes for the time of the typing.
//! - **Wayland** and **macOS**: not offered ([`Unavailable`]).
//!
//! Time is passed in as a [`Pace`], so tests do not wait.

use std::fmt;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

#[cfg(any(test, feature = "fake"))]
mod fake;
#[cfg(windows)]
mod windows;
#[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
mod x11;

#[cfg(any(test, feature = "fake"))]
pub use fake::FakeDesktop;

/// A window of some program, as noted when it was in front.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetWindow {
    /// The system's handle: an `HWND`, or an X window id.
    pub id: u64,
    /// The process the window belongs to.
    pub pid: u32,
    /// When that process started, where the system says, so that another one that later
    /// gets the same number is not taken for it.
    pub started: Option<u64>,
    /// The file name of the program.
    pub program: String,
    /// The window's title, for display alone.
    pub title: String,
    /// The program runs at a higher integrity level than this one (Windows), and would
    /// receive nothing typed by it.
    pub elevated: bool,
}

/// Why this system offers no typing into other programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    /// A Wayland session: it does not say which window has the keyboard.
    Wayland,
    /// No X display to type on.
    NoDisplay,
    /// An X server without the XTEST or XKB extension.
    NoXTest,
    /// A system this is not written for yet, macOS among them.
    System,
}

/// One key to type.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// The key that types this character.
    Character(char),
    /// Tab, from one field to the next.
    Tab,
}

// A character is a piece of a password: never in a log or a panic message.
impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Character(_) => "Character(..)",
            Self::Tab => "Tab",
        })
    }
}

/// A value that holds a character which would act as a key: a newline submits a form, a
/// tab moves to another field, an escape closes a dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlCharacter;

/// What is to be typed, wiped when dropped. It holds no control character but the Tab it
/// puts between a user name and a password itself.
#[derive(Clone, PartialEq, Eq)]
pub struct TypedText(Zeroizing<String>);

impl TypedText {
    /// The user name, Tab, the password.
    ///
    /// # Errors
    ///
    /// Either value holds a control character.
    pub fn login(username: &str, password: &str) -> Result<Self, ControlCharacter> {
        refuse_control_characters(username)?;
        refuse_control_characters(password)?;
        // Reserved up front: a buffer that grows leaves its old copy behind.
        let mut text = Zeroizing::new(String::with_capacity(username.len() + 1 + password.len()));
        text.push_str(username);
        text.push('\t');
        text.push_str(password);
        Ok(Self(text))
    }

    /// The password alone.
    ///
    /// # Errors
    ///
    /// The value holds a control character.
    pub fn password(password: &str) -> Result<Self, ControlCharacter> {
        refuse_control_characters(password)?;
        Ok(Self(Zeroizing::new(password.to_owned())))
    }

    /// The keys that type it, in order.
    pub fn keys(&self) -> impl Iterator<Item = Key> + '_ {
        self.0.chars().map(|character| match character {
            '\t' => Key::Tab,
            other => Key::Character(other),
        })
    }
}

impl fmt::Debug for TypedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TypedText(..)")
    }
}

/// Refuses a value that would press keys of its own.
///
/// # Errors
///
/// `value` holds a control character, or one of Unicode's line and paragraph separators,
/// which some programs read as Enter.
pub fn refuse_control_characters(value: &str) -> Result<(), ControlCharacter> {
    let acts_as_a_key =
        |character: char| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}');
    if value.chars().any(acts_as_a_key) { Err(ControlCharacter) } else { Ok(()) }
}

/// Why nothing, or not all, was typed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypingError {
    /// The target runs at a higher integrity level. Nothing was typed.
    Elevated,
    /// The target did not get the keyboard. Nothing was typed.
    NotFocused,
    /// A modifier key stayed held down. Nothing was typed.
    ModifiersHeld,
    /// A character no key can be made to type. Nothing was typed.
    Unmappable,
    /// The keyboard went elsewhere, or a modifier was pressed, part way.
    Interrupted,
    /// The system refused, in its words.
    Failed {
        /// What it said. Never holds what was being typed.
        message: String,
        /// Whether some of the text was typed before.
        part_typed: bool,
    },
}

/// What a system offers for typing into another program.
pub trait Desktop: Send + Sync {
    /// Why this system has none of the rest, if it has not.
    fn unavailable(&self) -> Option<Unavailable>;

    /// The window that has the keyboard now; `None` when there is none, or it cannot be
    /// told whose it is.
    fn front_window(&self) -> Option<TargetWindow>;

    /// Asks the system to give `target` the keyboard. It may not: [`Desktop::has_focus`]
    /// says.
    fn bring_forward(&self, target: &TargetWindow);

    /// Whether `target`, that window of that process, has the keyboard now.
    fn has_focus(&self, target: &TargetWindow) -> bool;

    /// Whether the process of `target` is still the one that was noted.
    fn same_process(&self, target: &TargetWindow) -> bool {
        started_at(target.pid) == target.started
    }

    /// Whether the person holds Shift, Control, Alt or the system key, which would turn a
    /// character into a command.
    fn modifiers_held(&self) -> bool;

    /// A keyboard that can type every key of `text`.
    ///
    /// # Errors
    ///
    /// [`TypingError::Unmappable`] or [`TypingError::Failed`], before anything is typed.
    fn keyboard(&self, text: &TypedText) -> Result<Box<dyn Keyboard + '_>, TypingError>;
}

/// Types single keys into whatever has the keyboard. Dropping it undoes what preparing it
/// changed.
pub trait Keyboard {
    /// Presses and releases `key`.
    ///
    /// # Errors
    ///
    /// The system refused; the message never holds the character.
    fn press(&mut self, key: Key) -> Result<(), String>;
}

/// When the process `pid` started, where the system says.
fn started_at(pid: u32) -> Option<u64> {
    chaveiro_peercred::ProcessInfo::of(pid).ok()?.start_time
}

/// The system's desktop.
#[must_use]
pub fn system_desktop() -> Arc<dyn Desktop> {
    #[cfg(windows)]
    {
        Arc::new(windows::WindowsDesktop)
    }
    #[cfg(all(unix, not(target_vendor = "apple"), not(target_os = "android")))]
    {
        x11::system_desktop()
    }
    #[cfg(any(
        not(any(unix, windows)),
        all(unix, any(target_vendor = "apple", target_os = "android"))
    ))]
    {
        Arc::new(UnavailableDesktop(Unavailable::System))
    }
}

/// A system with no typing into other programs: no window is ever in front, and none gets
/// the keyboard.
#[derive(Debug, Clone, Copy)]
pub struct UnavailableDesktop(pub Unavailable);

impl Desktop for UnavailableDesktop {
    fn unavailable(&self) -> Option<Unavailable> {
        Some(self.0)
    }

    fn front_window(&self) -> Option<TargetWindow> {
        None
    }

    fn bring_forward(&self, _target: &TargetWindow) {}

    fn has_focus(&self, _target: &TargetWindow) -> bool {
        false
    }

    fn modifiers_held(&self) -> bool {
        false
    }

    fn keyboard(&self, _text: &TypedText) -> Result<Box<dyn Keyboard + '_>, TypingError> {
        let message = "(auto-type): expected a system that types | received: one that does not";
        Err(TypingError::Failed { message: message.to_owned(), part_typed: false })
    }
}

/// How long [`type_into`] waits, and between what.
#[derive(Debug, Clone, Copy)]
pub struct Pace {
    /// How long the target has to get the keyboard.
    pub focus_wait: Duration,
    /// How long the person has to let go of the modifiers, such as those of the key that
    /// asked for the typing.
    pub modifier_wait: Duration,
    /// How long the target has, once it has the keyboard and the keys are ready, to put
    /// its cursor back.
    pub settle: Duration,
    /// Between two keys.
    pub between_keys: Duration,
    /// After Tab: a page may move the focus by script.
    pub after_tab: Duration,
    /// How often a wait looks again.
    pub look_every: Duration,
}

impl Pace {
    /// What the window uses.
    pub const PERSON: Self = Self {
        focus_wait: Duration::from_secs(2),
        modifier_wait: Duration::from_secs(3),
        settle: Duration::from_millis(150),
        between_keys: Duration::from_millis(10),
        after_tab: Duration::from_millis(150),
        look_every: Duration::from_millis(10),
    };
}

/// Types `text` into `target`, and only into it. See the [module documentation](self).
///
/// # Errors
///
/// See [`TypingError`], which says whether something was typed.
pub fn type_into(
    desktop: &dyn Desktop,
    target: &TargetWindow,
    text: &TypedText,
    pace: &Pace,
) -> Result<(), TypingError> {
    if target.elevated {
        return Err(TypingError::Elevated);
    }
    let focused = || desktop.has_focus(target);
    if !wait_until(pace.focus_wait, pace.look_every, focused) || !desktop.same_process(target) {
        return Err(TypingError::NotFocused);
    }
    if !wait_until(pace.modifier_wait, pace.look_every, || !desktop.modifiers_held()) {
        return Err(TypingError::ModifiersHeld);
    }
    let mut keyboard = desktop.keyboard(text)?;
    thread::sleep(pace.settle);
    for (typed, key) in text.keys().enumerate() {
        let part_typed = typed > 0;
        if !focused() || desktop.modifiers_held() {
            return Err(match (part_typed, focused()) {
                (true, _) => TypingError::Interrupted,
                (false, false) => TypingError::NotFocused,
                (false, true) => TypingError::ModifiersHeld,
            });
        }
        keyboard.press(key).map_err(|message| TypingError::Failed { message, part_typed })?;
        thread::sleep(if key == Key::Tab { pace.after_tab } else { pace.between_keys });
    }
    Ok(())
}

/// Looks every `every` until `reached` holds, for at most `patience`.
fn wait_until(patience: Duration, every: Duration, reached: impl Fn() -> bool) -> bool {
    let started = Instant::now();
    loop {
        if reached() {
            return true;
        }
        if started.elapsed() >= patience {
            return false;
        }
        thread::sleep(every);
    }
}

#[cfg(test)]
mod tests;
