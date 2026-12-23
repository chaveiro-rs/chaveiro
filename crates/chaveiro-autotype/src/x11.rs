// SPDX-License-Identifier: GPL-3.0-or-later

//! X11, through `x11rb`: the window manager's `_NET_ACTIVE_WINDOW`, the input focus, and
//! XTEST.
//!
//! XTEST presses keycodes, and the keymap says which character each one types under which
//! modifiers and layout group. So while typing: the first group is locked and Caps Lock
//! released, a character found at a key's first two levels is typed there (with Shift for
//! the second), and one the keymap lacks gets a spare keycode. All of it is put back when
//! the keyboard is dropped.

use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use x11rb::connection::Connection;
use x11rb::protocol::xkb::{self, ConnectionExt as _};
use x11rb::protocol::xproto::{
    AtomEnum, ClientMessageEvent, ConnectionExt as _, EventMask, KEY_PRESS_EVENT,
    KEY_RELEASE_EVENT, KeyButMask, ModMask, Window,
};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;
use zeroize::Zeroizing;

use crate::{
    Desktop, Key, Keyboard, TargetWindow, TypedText, TypingError, Unavailable, UnavailableDesktop,
};

/// The keysym of the Tab key.
const TAB_KEYSYM: u32 = 0xff09;

/// How long programs have to read the keys before spare keycodes are taken back: a program
/// that looks a key up after that reads no character.
const REMAP_LINGER: Duration = Duration::from_millis(300);

/// The desktop of this X session, or why there is none: a Wayland session is not one, even
/// with an X server beside it, since XTEST there reaches X programs alone and nothing says
/// which window has the keyboard.
pub(crate) fn system_desktop() -> Arc<dyn Desktop> {
    let set = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    let wayland = set("WAYLAND_DISPLAY")
        || std::env::var_os("XDG_SESSION_TYPE").is_some_and(|kind| kind == "wayland");
    if wayland {
        return Arc::new(UnavailableDesktop(Unavailable::Wayland));
    }
    if !set("DISPLAY") {
        return Arc::new(UnavailableDesktop(Unavailable::NoDisplay));
    }
    Arc::new(X11Desktop::new(None))
}

/// An X display.
pub(crate) struct X11Desktop {
    /// The display named, else the one of the environment.
    display: Option<String>,
    /// The connection the looks at the windows share.
    session: Mutex<Option<Arc<Session>>>,
}

struct Session {
    connection: RustConnection,
    root: Window,
    active_window: u32,
    window_pid: u32,
    window_name: u32,
    utf8_string: u32,
}

impl Session {
    fn open(display: Option<&str>) -> Option<Self> {
        let (connection, screen) = RustConnection::connect(display).ok()?;
        let root = connection.setup().roots.get(screen)?.root;
        let atom = |name: &str| {
            Some(connection.intern_atom(false, name.as_bytes()).ok()?.reply().ok()?.atom)
        };
        Some(Self {
            active_window: atom("_NET_ACTIVE_WINDOW")?,
            window_pid: atom("_NET_WM_PID")?,
            window_name: atom("_NET_WM_NAME")?,
            utf8_string: atom("UTF8_STRING")?,
            connection,
            root,
        })
    }

    /// Whether the server has what typing takes: XTEST and XKB.
    fn can_type(&self) -> bool {
        let xtest = self.connection.xtest_get_version(2, 2);
        let xkb = self.connection.xkb_use_extension(1, 0);
        xtest.is_ok_and(|cookie| cookie.reply().is_ok())
            && xkb.is_ok_and(|cookie| cookie.reply().is_ok_and(|reply| reply.supported))
    }

    /// The first value of a property of 32-bit values.
    fn value_of(&self, window: Window, property: u32) -> Option<u32> {
        let reply = self
            .connection
            .get_property(false, window, property, AtomEnum::ANY, 0, 1)
            .ok()?
            .reply()
            .ok()?;
        reply.value32()?.next()
    }

    fn active(&self) -> Option<Window> {
        self.value_of(self.root, self.active_window).filter(|window| *window != 0)
    }

    fn title_of(&self, window: Window) -> String {
        let read = |property: u32, kind: u32| {
            let cookie = self.connection.get_property(false, window, property, kind, 0, 64);
            let value = cookie.ok()?.reply().ok()?.value;
            (!value.is_empty()).then(|| String::from_utf8_lossy(&value).into_owned())
        };
        read(self.window_name, self.utf8_string)
            .or_else(|| read(AtomEnum::WM_NAME.into(), AtomEnum::ANY.into()))
            .unwrap_or_default()
    }

    /// Whether the keyboard is in `window`: the window manager's word for the active
    /// window is not where the server sends keys, which a program may have taken.
    fn keyboard_is_in(&self, window: Window) -> bool {
        let Some(mut at) = self
            .connection
            .get_input_focus()
            .ok()
            .and_then(|cookie| cookie.reply().ok())
            .map(|reply| reply.focus)
        else {
            return false;
        };
        // 0 is no focus and 1 follows the pointer.
        while at > 1 && at != self.root {
            if at == window {
                return true;
            }
            let tree = self.connection.query_tree(at).ok().and_then(|cookie| cookie.reply().ok());
            match tree {
                Some(tree) => at = tree.parent,
                None => return false,
            }
        }
        false
    }
}

impl X11Desktop {
    /// The desktop of `display`, such as `:99`, or of `DISPLAY`.
    #[must_use]
    fn new(display: Option<String>) -> Self {
        Self { display, session: Mutex::new(None) }
    }

    fn session(&self) -> Option<Arc<Session>> {
        let mut held = self.session.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(session) = held.as_ref() {
            // Nothing here listens: what the server sends is thrown away.
            while let Ok(Some(_)) = session.connection.poll_for_event() {}
        } else {
            *held = Session::open(self.display.as_deref()).map(Arc::new);
        }
        held.clone()
    }
}

impl Desktop for X11Desktop {
    fn unavailable(&self) -> Option<Unavailable> {
        match self.session() {
            None => Some(Unavailable::NoDisplay),
            Some(session) if !session.can_type() => Some(Unavailable::NoXTest),
            Some(_) => None,
        }
    }

    fn front_window(&self) -> Option<TargetWindow> {
        let session = self.session()?;
        let window = session.active()?;
        // Set by the program itself: without it there is no telling whose the window is.
        let pid = session.value_of(window, session.window_pid)?;
        let process = chaveiro_peercred::ProcessInfo::of(pid).ok()?;
        Some(TargetWindow {
            id: u64::from(window),
            pid,
            started: process.start_time,
            program: process.name,
            title: session.title_of(window),
            elevated: false,
        })
    }

    fn bring_forward(&self, target: &TargetWindow) {
        let (Some(session), Ok(window)) = (self.session(), Window::try_from(target.id)) else {
            return;
        };
        // Source 2, a pager: the request follows the person's own action, which window
        // managers would otherwise weigh against focus stealing.
        let event = ClientMessageEvent::new(32, window, session.active_window, [2, 0, 0, 0, 0]);
        let to_manager = EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY;
        if session.connection.send_event(false, session.root, to_manager, event).is_ok() {
            let _ = session.connection.flush();
        }
    }

    fn has_focus(&self, target: &TargetWindow) -> bool {
        let (Some(session), Ok(window)) = (self.session(), Window::try_from(target.id)) else {
            return false;
        };
        session.active() == Some(window)
            && session.value_of(window, session.window_pid) == Some(target.pid)
            && session.keyboard_is_in(window)
    }

    fn modifiers_held(&self) -> bool {
        // Num Lock (Mod2) and Caps Lock are states, not keys held.
        let held = KeyButMask::SHIFT
            | KeyButMask::CONTROL
            | KeyButMask::MOD1
            | KeyButMask::MOD3
            | KeyButMask::MOD4
            | KeyButMask::MOD5;
        self.session().is_some_and(|session| {
            session
                .connection
                .query_pointer(session.root)
                .ok()
                .and_then(|cookie| cookie.reply().ok())
                .is_some_and(|reply| u16::from(reply.mask) & u16::from(held) != 0)
        })
    }

    fn keyboard(&self, text: &TypedText) -> Result<Box<dyn Keyboard + '_>, TypingError> {
        // A connection of its own: it must live until the keymap is put back.
        let session = Session::open(self.display.as_deref())
            .ok_or_else(|| refused("connect", "no connection to the X server"))?;
        if !session.can_type() {
            return Err(refused("XTEST", "a server without XTEST or XKB"));
        }
        XTestKeyboard::prepare(session, text)
            .map(|keyboard| Box::new(keyboard) as Box<dyn Keyboard>)
    }
}

/// A failure before anything was typed.
fn refused(step: &str, received: impl std::fmt::Display) -> TypingError {
    let message = format!("(X11 {step}): expected the server's answer | received: {received}");
    TypingError::Failed { message, part_typed: false }
}

/// Where a character is typed.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stroke {
    keycode: u8,
    shift: bool,
}

/// How to type a set of keysyms on one keymap.
struct Plan {
    /// Each keysym with its stroke. The keysyms are the characters of the text.
    strokes: Zeroizing<Vec<(u32, u8, bool)>>,
    /// The spare keycodes to give a keysym each, for the time of the typing.
    remapped: Zeroizing<Vec<(u8, u32)>>,
}

impl Plan {
    fn stroke_of(&self, keysym: u32) -> Option<Stroke> {
        self.strokes
            .iter()
            .find(|(known, _, _)| *known == keysym)
            .map(|&(_, keycode, shift)| Stroke { keycode, shift })
    }
}

/// The keysym of `key`: Latin-1 characters are their own, the others are Unicode's.
fn keysym_of(key: Key) -> u32 {
    match key {
        Key::Tab => TAB_KEYSYM,
        Key::Character(character) => match u32::from(character) {
            latin @ (0x20..=0x7e | 0xa0..=0xff) => latin,
            other => 0x0100_0000 | other,
        },
    }
}

/// Finds a stroke for each keysym of `wanted` (sorted, without repeats) on `keymap`, which
/// holds `per_keycode` keysyms for each keycode from `first_keycode` on. `modifiers` are
/// the keycodes of modifier keys, never used to type.
///
/// Only the first two levels of the first group are used: the plain key, and with Shift.
///
/// `None` when the keymap has no spare keycode left for a keysym it lacks.
fn plan(
    keymap: &[u32],
    per_keycode: usize,
    first_keycode: u8,
    modifiers: &[u8],
    wanted: &[u32],
) -> Option<Plan> {
    let rows = || {
        keymap
            .chunks_exact(per_keycode.max(1))
            .zip(first_keycode..=u8::MAX)
            .filter(|(_, keycode)| !modifiers.contains(keycode))
    };
    let mut spares = rows().filter(|(row, _)| row.iter().all(|keysym| *keysym == 0));
    // Sized up front, so that no copy is left behind by growing.
    let mut strokes = Zeroizing::new(Vec::with_capacity(wanted.len()));
    let mut remapped = Zeroizing::new(Vec::with_capacity(wanted.len()));
    for &keysym in wanted {
        let at_level = |level: usize| {
            rows().find(|(row, _)| row.get(level) == Some(&keysym)).map(|(_, keycode)| keycode)
        };
        let found = at_level(0)
            .map(|keycode| (keycode, false))
            .or_else(|| at_level(1).map(|keycode| (keycode, true)));
        match found {
            Some((keycode, shift)) => strokes.push((keysym, keycode, shift)),
            None => {
                let (_, keycode) = spares.next()?;
                remapped.push((keycode, keysym));
                strokes.push((keysym, keycode, false));
            }
        }
    }
    Some(Plan { strokes, remapped })
}

/// Types through XTEST on the keymap it prepared, which it puts back when dropped.
struct XTestKeyboard {
    session: Session,
    plan: Plan,
    shift: u8,
    /// The keycodes given a keysym, to be emptied again.
    changed: Vec<u8>,
    /// The layout group and Caps Lock as they were, when they were changed.
    locks: Option<(ModMask, xkb::Group)>,
}

impl XTestKeyboard {
    fn prepare(session: Session, text: &TypedText) -> Result<Self, TypingError> {
        let connection = &session.connection;
        let keyboard = u16::from(xkb::ID::USE_CORE_KBD);
        let state = connection
            .xkb_get_state(keyboard)
            .map_err(|error| refused("XkbGetState", error))?
            .reply()
            .map_err(|error| refused("XkbGetState", error))?;
        let (first, last) = (connection.setup().min_keycode, connection.setup().max_keycode);
        let mapping = connection
            .get_keyboard_mapping(first, last - first + 1)
            .map_err(|error| refused("GetKeyboardMapping", error))?
            .reply()
            .map_err(|error| refused("GetKeyboardMapping", error))?;
        let modifiers = connection
            .get_modifier_mapping()
            .map_err(|error| refused("GetModifierMapping", error))?
            .reply()
            .map_err(|error| refused("GetModifierMapping", error))?;
        // The modifiers' keycodes come in eight rows of one width, Shift's first.
        let width = modifiers.keycodes.len() / 8;
        let shift = modifiers
            .keycodes
            .iter()
            .take(width)
            .copied()
            .find(|keycode| *keycode != 0)
            .ok_or_else(|| refused("GetModifierMapping", "no Shift key"))?;

        let mut wanted = Zeroizing::new(Vec::with_capacity(text.keys().count()));
        wanted.extend(text.keys().map(keysym_of));
        // Sorted: the keymap then says which characters, never their order.
        wanted.sort_unstable();
        wanted.dedup();
        let plan = plan(
            &mapping.keysyms,
            usize::from(mapping.keysyms_per_keycode),
            first,
            &modifiers.keycodes,
            &wanted,
        )
        .ok_or(TypingError::Unmappable)?;

        let caps = state.locked_mods & ModMask::LOCK;
        let locks = (state.group != xkb::Group::M1 || u16::from(caps) != 0)
            .then_some((caps, state.locked_group));
        // Held before anything changes, so that a failure from here on puts it all back.
        let mut prepared = Self { session, plan, shift, changed: Vec::new(), locks };
        if prepared.locks.is_some() {
            prepared
                .lock(ModMask::from(0_u16), xkb::Group::M1)
                .map_err(|error| refused("XkbLatchLockState", error))?;
        }
        for &(keycode, keysym) in prepared.plan.remapped.iter() {
            // Both levels, so that no rule of case turns the character into another.
            prepared
                .session
                .connection
                .change_keyboard_mapping(1, keycode, 2, &[keysym, keysym])
                .map_err(|error| refused("ChangeKeyboardMapping", error))?
                .check()
                .map_err(|error| refused("ChangeKeyboardMapping", error))?;
            prepared.changed.push(keycode);
        }
        prepared.sync().map_err(|message| refused("sync", message))?;
        Ok(prepared)
    }

    /// Locks Caps Lock as `caps` says, and the layout group `group`.
    fn lock(&self, caps: ModMask, group: xkb::Group) -> Result<(), String> {
        let keyboard = u16::from(xkb::ID::USE_CORE_KBD);
        let none = ModMask::from(0_u16);
        self.session
            .connection
            .xkb_latch_lock_state(keyboard, ModMask::LOCK, caps, true, group, none, false, 0)
            .map_err(|error| error.to_string())?
            .check()
            .map_err(|error| error.to_string())
    }

    fn event(&self, kind: u8, keycode: u8) -> Result<(), String> {
        self.session
            .connection
            .xtest_fake_input(kind, keycode, 0, self.session.root, 0, 0, 0)
            .map(drop)
            .map_err(|error| format!("(XTEST): expected the key taken | received: {error}"))
    }

    /// Returns once the server has done everything sent.
    fn sync(&self) -> Result<(), String> {
        let answered = |error: String| format!("(X11): expected an answer | received: {error}");
        self.session
            .connection
            .get_input_focus()
            .map_err(|error| answered(error.to_string()))?
            .reply()
            .map(drop)
            .map_err(|error| answered(error.to_string()))
    }
}

impl Keyboard for XTestKeyboard {
    fn press(&mut self, key: Key) -> Result<(), String> {
        let stroke = self
            .plan
            .stroke_of(keysym_of(key))
            .ok_or_else(|| "(XTEST): expected a key planned | received: none".to_owned())?;
        if stroke.shift {
            self.event(KEY_PRESS_EVENT, self.shift)?;
        }
        let pressed = self
            .event(KEY_PRESS_EVENT, stroke.keycode)
            .and_then(|()| self.event(KEY_RELEASE_EVENT, stroke.keycode));
        // Let go of Shift whatever became of the key.
        if stroke.shift {
            self.event(KEY_RELEASE_EVENT, self.shift)?;
        }
        pressed.and_then(|()| self.sync())
    }
}

impl Drop for XTestKeyboard {
    fn drop(&mut self) {
        if !self.changed.is_empty() {
            thread::sleep(REMAP_LINGER);
            for &keycode in &self.changed {
                // The keycode was spare: empty again is how it was.
                let _ = self
                    .session
                    .connection
                    .change_keyboard_mapping(1, keycode, 2, &[0, 0])
                    .map(|cookie| cookie.check());
            }
        }
        if let Some((caps, group)) = self.locks {
            let _ = self.lock(caps, group);
        }
        let _ = self.sync();
    }
}

#[cfg(test)]
mod tests;
