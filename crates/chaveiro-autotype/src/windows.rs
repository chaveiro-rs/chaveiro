// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: the foreground window, `SendInput` with `KEYEVENTF_UNICODE`, and the integrity
//! level that says whether input reaches a program at all.

// FFI: every `unsafe` block says why it is sound.
#![allow(unsafe_code)]

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HWND};
use windows_sys::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, MAPVK_VK_TO_VSC, MapVirtualKeyW, SendInput, VK_CONTROL, VK_LWIN, VK_MENU,
    VK_RWIN, VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetClassNameW, GetForegroundWindow, GetWindowTextW, GetWindowThreadProcessId, IsIconic,
    SW_RESTORE, SetForegroundWindow, ShowWindow,
};
use zeroize::Zeroize;

use crate::{Desktop, Key, Keyboard, TargetWindow, TypedText, TypingError, Unavailable};

/// The classes of the desktop and the taskbar: windows, but no program to type into.
const SHELL_CLASSES: [&str; 3] = ["Progman", "WorkerW", "Shell_TrayWnd"];

/// The Windows desktop of this session.
#[derive(Debug)]
pub(crate) struct WindowsDesktop;

impl Desktop for WindowsDesktop {
    fn unavailable(&self) -> Option<Unavailable> {
        None
    }

    fn front_window(&self) -> Option<TargetWindow> {
        // SAFETY: takes nothing and gives a window handle or null.
        let window = unsafe { GetForegroundWindow() };
        if window.is_null() || SHELL_CLASSES.contains(&class_of(window).as_str()) {
            return None;
        }
        let pid = process_of(window)?;
        let process = chaveiro_peercred::ProcessInfo::of(pid).ok()?;
        Some(TargetWindow {
            id: window as usize as u64,
            pid,
            started: process.start_time,
            program: process.name,
            title: title_of(window),
            elevated: above_this_process(pid),
        })
    }

    fn bring_forward(&self, target: &TargetWindow) {
        let window = handle_of(target);
        // SAFETY: `IsIconic`, `ShowWindow` and `SetForegroundWindow` take any handle value
        // and fail on one that names no window.
        let minimized = unsafe { IsIconic(window) } != 0;
        if minimized {
            // SAFETY: as above.
            unsafe { ShowWindow(window, SW_RESTORE) };
        }
        // SAFETY: as above.
        unsafe { SetForegroundWindow(window) };
        // Refused unless this process has the foreground or had the last input. The person
        // asked in its window, but the agent's dialog took both since and may still be
        // closing. An empty mouse event, which moves and presses nothing, makes this
        // process the one with the last input, as the dialog does to take the keyboard.
        // `has_focus` says what came of it.
        // SAFETY: takes nothing and gives a window handle or null.
        if unsafe { GetForegroundWindow() } != window {
            send_nothing();
            // SAFETY: as above.
            unsafe { SetForegroundWindow(window) };
        }
    }

    fn has_focus(&self, target: &TargetWindow) -> bool {
        // SAFETY: takes nothing and gives a window handle or null.
        let front = unsafe { GetForegroundWindow() };
        front == handle_of(target) && process_of(front) == Some(target.pid)
    }

    fn modifiers_held(&self) -> bool {
        [VK_SHIFT, VK_CONTROL, VK_MENU, VK_LWIN, VK_RWIN].into_iter().any(|key| {
            // SAFETY: takes a virtual key code. The high bit says the key is down.
            let state = unsafe { GetAsyncKeyState(i32::from(key)) };
            state < 0
        })
    }

    fn keyboard(&self, _text: &TypedText) -> Result<Box<dyn Keyboard + '_>, TypingError> {
        // Any character goes as its UTF-16 units, whatever the layout: nothing to prepare.
        Ok(Box::new(UnicodeKeyboard))
    }
}

/// One input event that does nothing.
fn send_nothing() {
    // SAFETY: an all-zero `INPUT` is a valid value of this plain C struct: a mouse event
    // with no movement and no button.
    let nothing: INPUT = unsafe { std::mem::zeroed() };
    // SAFETY: one initialized `INPUT` of the size given.
    unsafe { SendInput(1, &raw const nothing, size_of::<INPUT>() as i32) };
}

struct UnicodeKeyboard;

impl Keyboard for UnicodeKeyboard {
    fn press(&mut self, key: Key) -> Result<(), String> {
        let mut inputs = inputs_of(key);
        // Both halves of a surrogate pair, down and up, in one call: the system lets no
        // other input in between.
        // SAFETY: `inputs` holds `inputs.len()` initialized `INPUT`s of the size given.
        let sent =
            unsafe { SendInput(inputs.len() as u32, inputs.as_ptr(), size_of::<INPUT>() as i32) };
        let expected = inputs.len();
        wipe(&mut inputs);
        if sent as usize == expected {
            return Ok(());
        }
        Err(format!(
            "(SendInput): expected {expected} events taken | received: {sent}, {}",
            std::io::Error::last_os_error()
        ))
    }
}

/// The events that press and release `key`.
fn inputs_of(key: Key) -> Vec<INPUT> {
    let event = |virtual_key, scan, flags| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: virtual_key,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    match key {
        // A virtual key, not the character: programs move between fields on the key.
        Key::Tab => {
            // SAFETY: takes a key code and a mapping kind.
            let scan = unsafe { MapVirtualKeyW(u32::from(VK_TAB), MAPVK_VK_TO_VSC) } as u16;
            vec![event(VK_TAB, scan, 0), event(VK_TAB, scan, KEYEVENTF_KEYUP)]
        }
        Key::Character(character) => {
            let mut units = [0_u16; 2];
            // Room for both events of both units: the list never moves and leaves a copy.
            let mut events = Vec::with_capacity(4);
            for &unit in &*character.encode_utf16(&mut units) {
                events.push(event(0, unit, KEYEVENTF_UNICODE));
                events.push(event(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }
            units.zeroize();
            events
        }
    }
}

/// Overwrites the events, which carry the character typed.
fn wipe(inputs: &mut [INPUT]) {
    for input in inputs {
        // SAFETY: `input` is a valid `INPUT` to write to, and all zeros is one.
        unsafe { ptr::write_volatile(input, INPUT::default()) };
    }
}

fn handle_of(target: &TargetWindow) -> HWND {
    target.id as usize as HWND
}

fn process_of(window: HWND) -> Option<u32> {
    let mut pid = 0;
    // SAFETY: any handle value is allowed, and `pid` is there to be written to.
    let thread = unsafe { GetWindowThreadProcessId(window, &mut pid) };
    (thread != 0 && pid != 0).then_some(pid)
}

fn title_of(window: HWND) -> String {
    let mut buffer = [0_u16; 256];
    // For another process's window this reads the stored caption, with no message sent.
    // SAFETY: the length given is the buffer's.
    let length = unsafe { GetWindowTextW(window, buffer.as_mut_ptr(), buffer.len() as i32) };
    text_of(&buffer, length)
}

fn class_of(window: HWND) -> String {
    let mut buffer = [0_u16; 64];
    // SAFETY: the length given is the buffer's.
    let length = unsafe { GetClassNameW(window, buffer.as_mut_ptr(), buffer.len() as i32) };
    text_of(&buffer, length)
}

fn text_of(buffer: &[u16], length: i32) -> String {
    let length = usize::try_from(length).unwrap_or(0).min(buffer.len());
    String::from_utf16_lossy(buffer.get(..length).unwrap_or_default())
}

/// Whether `pid` runs at a higher integrity level than this process. One whose level
/// cannot be read counts as higher: what is typed into it would likely be dropped, and
/// nothing would say so.
fn above_this_process(pid: u32) -> bool {
    // SAFETY: opens a process by number for the one right asked.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let Some(process) = owned(process) else { return true };
    // SAFETY: the pseudo handle of this process, which needs no closing.
    let own = integrity_of(unsafe { GetCurrentProcess() });
    match (integrity_of(process.as_raw_handle()), own) {
        (Some(theirs), Some(ours)) => theirs > ours,
        _ => true,
    }
}

/// The relative id of the mandatory label of `process`'s token.
fn integrity_of(process: HANDLE) -> Option<u32> {
    let mut token = ptr::null_mut();
    // SAFETY: `process` is open and `token` is there to be written to.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return None;
    }
    let token = owned(token)?;
    // A label and its SID, aligned for the structure at the start.
    let mut buffer = [0_u64; 16];
    let mut length = 0;
    // SAFETY: the buffer is writable for the size given, and `length` for the size used.
    let read = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenIntegrityLevel,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        )
    };
    if read == 0 {
        return None;
    }
    // SAFETY: the call filled the buffer with a `TOKEN_MANDATORY_LABEL`, which it is
    // aligned for; its SID points into the same buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
    // SAFETY: `sid` is a valid SID while `buffer` lives.
    let count = unsafe { GetSidSubAuthorityCount(sid) };
    // SAFETY: the pointer is into the SID; a label SID has at least one sub-authority.
    let count = unsafe { *count };
    let last = u32::from(count).checked_sub(1)?;
    // SAFETY: `last` is within the SID's sub-authorities.
    let rid = unsafe { GetSidSubAuthority(sid, last) };
    // SAFETY: the pointer is into the SID.
    Some(unsafe { *rid })
}

/// Closes `handle` when dropped; `None` for a failed call's null.
fn owned(handle: HANDLE) -> Option<OwnedHandle> {
    // SAFETY: a handle just opened by this process and owned by nothing else.
    (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
}

#[cfg(test)]
mod tests;
