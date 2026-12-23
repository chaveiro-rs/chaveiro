// SPDX-License-Identifier: GPL-3.0-or-later

//! The typing test runs against an X server of its own, Xvfb, with one client: the test.
//! Nothing it types can reach another program. Without Xvfb it skips, unless
//! `CHAVEIRO_TEST_XVFB` is 1, as on CI's Linux runner.

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use x11rb::protocol::Event;
use x11rb::protocol::xproto::{CreateWindowAux, InputFocus, PropMode, WindowClass};
use x11rb::wrapper::ConnectionExt as _;

use super::*;
use crate::{Pace, type_into};

/// An Xvfb of the test's own, stopped when dropped.
struct XvfbServer {
    process: Child,
    display: String,
}

impl XvfbServer {
    fn start() -> Option<Self> {
        let spawned = Command::new("Xvfb")
            // The server picks a free display and writes its number to the first output.
            .args(["-displayfd", "1", "-screen", "0", "320x240x24", "-nolisten", "tcp"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let mut process = match spawned {
            Ok(process) => process,
            Err(error) => {
                assert!(
                    std::env::var_os("CHAVEIRO_TEST_XVFB").is_none_or(|value| value != "1"),
                    "(Xvfb): expected it started, CHAVEIRO_TEST_XVFB is 1 | received: {error}"
                );
                return None;
            }
        };
        let mut number = String::new();
        BufReader::new(process.stdout.take().unwrap()).read_line(&mut number).unwrap();
        let number = number.trim();
        assert!(!number.is_empty(), "(Xvfb): expected a display number | received: none");
        Some(Self { display: format!(":{number}"), process })
    }
}

impl Drop for XvfbServer {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// The program typed into: two windows, standing in for the window manager too.
struct Client {
    connection: RustConnection,
    root: Window,
    window: Window,
    other: Window,
}

/// What reached each of the client's windows.
#[derive(Default, Debug)]
struct Received {
    window: String,
    other: String,
    /// A key arrived with Caps Lock on.
    caps_lock_seen: bool,
}

impl Client {
    fn open(display: &str) -> Self {
        let (connection, screen) = RustConnection::connect(Some(display)).unwrap();
        let root = connection.setup().roots[screen].root;
        let open = || {
            let window = connection.generate_id().unwrap();
            let events = CreateWindowAux::new().event_mask(EventMask::KEY_PRESS);
            connection
                .create_window(
                    0,
                    window,
                    root,
                    0,
                    0,
                    100,
                    100,
                    0,
                    WindowClass::INPUT_OUTPUT,
                    0,
                    &events,
                )
                .unwrap();
            connection.map_window(window).unwrap().check().unwrap();
            window
        };
        let (window, other) = (open(), open());
        connection.xkb_use_extension(1, 0).unwrap().reply().unwrap();
        let client = Self { connection, root, window, other };
        client.put(client.window, "_NET_WM_PID", std::process::id());
        client.focus(client.window);
        client
    }

    fn atom(&self, name: &str) -> u32 {
        self.connection.intern_atom(false, name.as_bytes()).unwrap().reply().unwrap().atom
    }

    fn put(&self, window: Window, property: &str, value: u32) {
        let kind = u32::from(AtomEnum::CARDINAL);
        self.connection
            .change_property32(PropMode::REPLACE, window, self.atom(property), kind, &[value])
            .unwrap()
            .check()
            .unwrap();
    }

    /// Gives `window` the keyboard and names it the active one, as a window manager does.
    fn focus(&self, window: Window) {
        self.connection
            .set_input_focus(InputFocus::PARENT, window, x11rb::CURRENT_TIME)
            .unwrap()
            .check()
            .unwrap();
        self.put(self.root, "_NET_ACTIVE_WINDOW", window);
    }

    fn keymap(&self) -> (u8, Vec<u32>) {
        let setup = self.connection.setup();
        let (first, last) = (setup.min_keycode, setup.max_keycode);
        let reply = self.connection.get_keyboard_mapping(first, last - first + 1);
        let reply = reply.unwrap().reply().unwrap();
        (reply.keysyms_per_keycode, reply.keysyms)
    }

    /// The character a key press types by the keymap as it is now, as a program reads it.
    fn character_of(&self, keycode: u8, state: KeyButMask) -> Option<char> {
        let reply = self.connection.get_keyboard_mapping(keycode, 1).unwrap().reply().unwrap();
        let shift = u16::from(state) & u16::from(KeyButMask::SHIFT) != 0;
        let keysym = reply
            .keysyms
            .get(usize::from(shift))
            .copied()
            .filter(|keysym| *keysym != 0)
            .or_else(|| reply.keysyms.first().copied())?;
        match keysym {
            TAB_KEYSYM => Some('\t'),
            0xff0d => Some('\r'),
            0x20..=0x7e | 0xa0..=0xff => char::from_u32(keysym),
            0x0100_0000.. => char::from_u32(keysym - 0x0100_0000),
            // A modifier, which types nothing.
            _ => None,
        }
    }

    /// Reads key presses until `done`, calling `after` with what arrived so far.
    fn read(&self, done: &AtomicBool, mut after: impl FnMut(&Received)) -> Received {
        let mut received = Received::default();
        let mut quiet_since_done = 0;
        while quiet_since_done < 20 {
            match self.connection.poll_for_event().unwrap() {
                Some(Event::KeyPress(press)) => {
                    let lock = u16::from(KeyButMask::LOCK);
                    received.caps_lock_seen |= u16::from(press.state) & lock != 0;
                    if let Some(character) = self.character_of(press.detail, press.state) {
                        let to = if press.event == self.window {
                            &mut received.window
                        } else {
                            &mut received.other
                        };
                        to.push(character);
                    }
                    after(&received);
                }
                Some(_) => {}
                None => {
                    if done.load(Ordering::SeqCst) {
                        quiet_since_done += 1;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        received
    }

    /// Types `text` through `desktop` while reading what arrives.
    fn typed(
        &self,
        desktop: &X11Desktop,
        target: &TargetWindow,
        text: &TypedText,
        pace: Pace,
        after: impl FnMut(&Received) + Send,
    ) -> (Result<(), TypingError>, Received) {
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            let reading = scope.spawn(|| self.read(&done, after));
            let outcome = type_into(desktop, target, text, &pace);
            done.store(true, Ordering::SeqCst);
            (outcome, reading.join().unwrap())
        })
    }
}

#[test]
fn types_into_a_window_of_its_own_x_server_and_puts_the_keyboard_back() {
    let Some(server) = XvfbServer::start() else {
        eprintln!("skipped: no Xvfb");
        return;
    };
    let client = Client::open(&server.display);
    let desktop = X11Desktop::new(Some(server.display.clone()));
    assert_eq!(desktop.unavailable(), None, "(Xvfb): expected XTEST and XKB");

    let Some(target) = desktop.front_window() else {
        panic!("(front window): expected the test's window | received: none");
    };
    assert_eq!(
        (target.id, target.pid),
        (u64::from(client.window), std::process::id()),
        "(front window): expected the test's window and process | received: {target:?}"
    );

    // Caps Lock on: it is released while typing and put back.
    let keyboard = u16::from(xkb::ID::USE_CORE_KBD);
    let none = ModMask::from(0_u16);
    client
        .connection
        .xkb_latch_lock_state(
            keyboard,
            ModMask::LOCK,
            ModMask::LOCK,
            false,
            xkb::Group::M1,
            none,
            false,
            0,
        )
        .unwrap()
        .check()
        .unwrap();
    let keymap = client.keymap();

    // Plain, shifted, characters a US keymap lacks, and one outside the BMP.
    let expected = "jo\u{e3}o\tP\u{e4}ss W0rd!\u{20ac}\u{1f511}~";
    let (username, password) = expected.split_once('\t').unwrap();
    let text = TypedText::login(username, password).unwrap();
    let (outcome, received) = client.typed(&desktop, &target, &text, Pace::PERSON, |_| {});
    assert_eq!(outcome, Ok(()), "(typing): expected it typed");
    assert_eq!(
        received.window, expected,
        "(typed): expected the login and no Return | received: {received:?}"
    );
    assert_eq!(received.other, "", "(typed): expected nothing elsewhere");
    assert!(!received.caps_lock_seen, "(typing): expected Caps Lock released meanwhile");
    let state = client.connection.xkb_get_state(keyboard).unwrap().reply().unwrap();
    assert_ne!(
        u16::from(state.locked_mods & ModMask::LOCK),
        0,
        "(after the typing): expected Caps Lock on again"
    );
    assert!(client.keymap() == keymap, "(after the typing): expected the keymap as it was");

    // A held modifier types nothing.
    let (_, keysyms) = client.keymap();
    let per = keysyms.len() / usize::from(u8::MAX - client.connection.setup().min_keycode + 1);
    let control = keysyms.chunks_exact(per).position(|row| row[0] == 0xffe3).unwrap();
    let control = client.connection.setup().min_keycode + u8::try_from(control).unwrap();
    let press = |kind: u8| {
        client
            .connection
            .xtest_fake_input(kind, control, 0, client.root, 0, 0, 0)
            .unwrap()
            .check()
            .unwrap();
    };
    press(KEY_PRESS_EVENT);
    let impatient = Pace { modifier_wait: Duration::from_millis(50), ..Pace::PERSON };
    let (outcome, received) = client.typed(&desktop, &target, &text, impatient, |_| {});
    press(KEY_RELEASE_EVENT);
    assert_eq!(outcome, Err(TypingError::ModifiersHeld), "(Control held): expected nothing");
    assert_eq!(received.window, "", "(Control held): expected nothing typed");

    // The keyboard taken away part way stops the typing.
    let text = TypedText::password("abcdefghijklmnopqrst").unwrap();
    let slow = Pace { between_keys: Duration::from_millis(30), ..Pace::PERSON };
    let mut moved = false;
    let (outcome, received) = client.typed(&desktop, &target, &text, slow, |received| {
        if !moved && received.window.len() >= 3 {
            client.focus(client.other);
            moved = true;
        }
    });
    assert_eq!(
        outcome,
        Err(TypingError::Interrupted),
        "(keyboard taken part way): expected the typing interrupted | received: {outcome:?}"
    );
    assert!(
        received.window.len() < 20 && received.other.len() <= 1,
        "(after the keyboard left): expected it stopped, at most one key past the switch | \
         received: {received:?}"
    );

    // A window that does not have the keyboard gets nothing.
    let (outcome, received) = client.typed(&desktop, &target, &text, impatient, |_| {});
    assert_eq!(outcome, Err(TypingError::NotFocused), "(focus elsewhere): expected nothing");
    assert_eq!((received.window.as_str(), received.other.as_str()), ("", ""));
}

#[test]
fn the_plan_uses_the_first_two_levels_and_spare_keycodes_for_the_rest() {
    // Keycodes 8 to 12: a letter, a digit with its shift, a modifier, and two spare.
    let keymap =
        [u32::from('a'), u32::from('A'), u32::from('1'), u32::from('!'), 0xffe1, 0, 0, 0, 0, 0];
    let wanted = [u32::from('!'), u32::from('1'), u32::from('A'), 0x0100_20ac];
    let plan = plan(&keymap, 2, 8, &[10], &wanted).unwrap();
    let strokes: Vec<(u8, bool)> = wanted
        .iter()
        .map(|keysym| plan.stroke_of(*keysym).map(|stroke| (stroke.keycode, stroke.shift)))
        .map(Option::unwrap)
        .collect();
    assert_eq!(
        strokes,
        [(9, true), (9, false), (8, true), (11, false)],
        "(strokes): received: {strokes:?}"
    );
    assert_eq!(*plan.remapped, [(11, 0x0100_20ac)], "(spare keycodes): the first one");
}

#[test]
fn a_keymap_without_a_spare_keycode_refuses_a_character_it_lacks() {
    let keymap = [u32::from('a'), u32::from('A')];
    assert!(plan(&keymap, 2, 8, &[], &[u32::from('a')]).is_some(), "(a): expected planned");
    assert!(
        plan(&keymap, 2, 8, &[], &[u32::from('z')]).is_none(),
        "(z on a full keymap): expected no plan"
    );
}

#[test]
fn a_keysym_is_latin_1_itself_or_the_unicode_one() {
    for (key, expected) in [
        (Key::Tab, 0xff09),
        (Key::Character('a'), 0x61),
        (Key::Character('\u{e9}'), 0xe9),
        (Key::Character('\u{20ac}'), 0x0100_20ac),
        (Key::Character('\u{1f511}'), 0x0101_f511),
    ] {
        assert_eq!(keysym_of(key), expected, "({key:?}): expected {expected:#x}");
    }
}
