// SPDX-License-Identifier: GPL-3.0-or-later

//! Types into windows the test makes itself. [`type_into`] sends a key only while the
//! window named has the keyboard, so nothing reaches anybody else's program; without a
//! desktop that gives the test's window the keyboard, the test skips.

use std::cell::RefCell;
use std::thread;
use std::time::Duration;

use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{INPUT_MOUSE, MOUSEEVENTF_MOVE, MOUSEINPUT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE, PeekMessageW,
    RegisterClassW, TranslateMessage, WM_CHAR, WNDCLASSW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

use super::*;
use crate::{Pace, type_into};

thread_local! {
    /// The UTF-16 units each window of this thread was sent as characters.
    static CHARACTERS: RefCell<Vec<(HWND, u16)>> = const { RefCell::new(Vec::new()) };
}

unsafe extern "system" fn record_characters(
    window: HWND,
    message: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    if message == WM_CHAR {
        CHARACTERS.with_borrow_mut(|seen| seen.push((window, wparam as u16)));
        return 0;
    }
    // SAFETY: the arguments are the ones the system gave.
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}

/// A window of the test's own, destroyed when dropped.
struct OwnWindow(HWND);

impl OwnWindow {
    fn open(title: &str) -> Self {
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
        let (class, title) = (wide("chaveiro-autotype-test"), wide(title));
        // SAFETY: a null name asks for this program's module.
        let module = unsafe { GetModuleHandleW(ptr::null()) };
        let registration = WNDCLASSW {
            lpfnWndProc: Some(record_characters),
            hInstance: module,
            lpszClassName: class.as_ptr(),
            // SAFETY: all zeros is an empty registration.
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: the class name outlives the call; a second registration fails and the
        // first stands.
        unsafe { RegisterClassW(&registration) };
        // SAFETY: the strings are terminated and outlive the call.
        let window = unsafe {
            CreateWindowExW(
                0,
                class.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                100,
                100,
                320,
                160,
                ptr::null_mut(),
                ptr::null_mut(),
                module,
                ptr::null(),
            )
        };
        assert!(!window.is_null(), "(test window): expected it created");
        Self(window)
    }

    /// The text this window was sent.
    fn text(&self) -> String {
        let units: Vec<u16> = CHARACTERS.with_borrow(|seen| {
            seen.iter().filter(|(window, _)| *window == self.0).map(|(_, unit)| *unit).collect()
        });
        String::from_utf16_lossy(&units)
    }
}

impl Drop for OwnWindow {
    fn drop(&mut self) {
        // SAFETY: the window was made by this thread.
        unsafe { DestroyWindow(self.0) };
    }
}

/// Handles what the system queued for this thread's windows.
fn pump() {
    // SAFETY: all zeros is an empty message.
    let mut message: MSG = unsafe { std::mem::zeroed() };
    // SAFETY: `message` is there to be written to.
    while unsafe { PeekMessageW(&mut message, ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
        // SAFETY: a message just taken from the queue.
        unsafe { TranslateMessage(&message) };
        // SAFETY: as above.
        unsafe { DispatchMessageW(&message) };
    }
}

/// Gives `window` the keyboard, if this session lets a test have it.
fn take_the_keyboard(window: &OwnWindow) -> bool {
    for attempt in 0..2 {
        if attempt == 1 {
            // A process that sent the last input may take the foreground. A mouse move by
            // nothing presses no key and moves no pointer.
            let nothing = INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            };
            // SAFETY: one initialized `INPUT` of the size given.
            unsafe { SendInput(1, &nothing, size_of::<INPUT>() as i32) };
        }
        // SAFETY: a window of this thread.
        unsafe { SetForegroundWindow(window.0) };
        for _ in 0..20 {
            pump();
            // SAFETY: takes nothing.
            if unsafe { GetForegroundWindow() } == window.0 {
                return true;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    false
}

/// Types `text` into `target` on another thread while this one serves its windows, calling
/// `meanwhile` between messages.
fn type_while_pumping(
    target: &TargetWindow,
    text: &TypedText,
    pace: Pace,
    mut meanwhile: impl FnMut(),
) -> Result<(), TypingError> {
    thread::scope(|scope| {
        let typing = scope.spawn(|| type_into(&WindowsDesktop, target, text, &pace));
        while !typing.is_finished() {
            pump();
            meanwhile();
            thread::sleep(Duration::from_millis(1));
        }
        for _ in 0..20 {
            pump();
            thread::sleep(Duration::from_millis(5));
        }
        typing.join().unwrap()
    })
}

/// The one test that types into the real desktop: a whole login, then one that loses the
/// keyboard part way.
#[test]
fn types_into_a_window_of_its_own_and_stops_when_the_keyboard_leaves_it() {
    let window = OwnWindow::open("chaveiro auto-type test");
    if !take_the_keyboard(&window) {
        eprintln!("skipped: this session does not give the test's window the keyboard");
        return;
    }
    let desktop = WindowsDesktop;
    let Some(target) = desktop.front_window() else {
        panic!("(front window): expected the test's window | received: none");
    };
    assert_eq!(
        (target.id, target.pid),
        (window.0 as usize as u64, std::process::id()),
        "(front window): expected the test's window and process | received: {target:?}"
    );
    assert!(!target.elevated, "(own window): expected no higher integrity level");

    // Non-ASCII, a character outside the BMP, and the Tab between the two values.
    let text = TypedText::login("jo\u{e3}o", "p\u{e4}ss \u{1f511}\u{20ac}~^").unwrap();
    let outcome = type_while_pumping(&target, &text, Pace::PERSON, || {});
    if outcome == Err(TypingError::NotFocused) || outcome == Err(TypingError::Interrupted) {
        eprintln!("skipped: something else took the keyboard during the test ({outcome:?})");
        return;
    }
    assert_eq!(outcome, Ok(()), "(typing): expected it typed");
    let received = window.text();
    assert_eq!(
        received, "jo\u{e3}o\tp\u{e4}ss \u{1f511}\u{20ac}~^",
        "(typed): expected the login and no Return | received: {received:?}"
    );

    let other = OwnWindow::open("chaveiro auto-type test, the other window");
    if !take_the_keyboard(&window) {
        eprintln!("skipped: the keyboard did not come back to the first window");
        return;
    }
    CHARACTERS.with_borrow_mut(Vec::clear);
    let text = TypedText::password("abcdefghijklmnopqrst").unwrap();
    let slow = Pace { between_keys: Duration::from_millis(30), ..Pace::PERSON };
    let mut moved = false;
    let outcome = type_while_pumping(&target, &text, slow, || {
        if !moved && window.text().len() >= 3 {
            // SAFETY: a window of this thread, which has the foreground to give.
            unsafe { SetForegroundWindow(other.0) };
            moved = true;
        }
    });
    assert_eq!(
        outcome,
        Err(TypingError::Interrupted),
        "(keyboard taken part way): expected the typing interrupted | received: {outcome:?}"
    );
    let (first, second) = (window.text(), other.text());
    assert!(
        first.len() < 20 && second.len() <= 1,
        "(after the keyboard left): expected it stopped, at most one key past the switch | \
         received: {first:?} and {second:?}"
    );
}

/// The UTF-16 unit, virtual key and flags of each event.
fn events_of(inputs: &[INPUT]) -> Vec<(u16, u16, u32)> {
    inputs
        .iter()
        .map(|input| {
            // SAFETY: every event these tests read is a keyboard one.
            let key = unsafe { input.Anonymous.ki };
            (key.wScan, key.wVk, key.dwFlags)
        })
        .collect()
}

#[test]
fn a_character_goes_as_its_utf16_units_in_one_batch_and_tab_as_a_key() {
    const DOWN: u32 = KEYEVENTF_UNICODE;
    const UP: u32 = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
    let one = events_of(&inputs_of(Key::Character('\u{e9}')));
    assert_eq!(one, [(0xe9, 0, DOWN), (0xe9, 0, UP)], "(U+00E9): received: {one:?}");
    let pair = events_of(&inputs_of(Key::Character('\u{1f511}')));
    assert_eq!(
        pair,
        [(0xd83d, 0, DOWN), (0xd83d, 0, UP), (0xdd11, 0, DOWN), (0xdd11, 0, UP)],
        "(U+1F511): expected both halves of the pair together | received: {pair:?}"
    );
    let tab: Vec<(u16, u32)> =
        events_of(&inputs_of(Key::Tab)).iter().map(|event| (event.1, event.2)).collect();
    assert_eq!(tab, [(VK_TAB, 0), (VK_TAB, KEYEVENTF_KEYUP)], "(Tab): received: {tab:?}");
}

#[test]
fn a_sent_event_is_wiped_of_its_character() {
    let mut inputs = inputs_of(Key::Character('x'));
    wipe(&mut inputs);
    let left = events_of(&inputs);
    assert_eq!(left, [(0, 0, 0), (0, 0, 0)], "(after the wipe): received: {left:?}");
}
