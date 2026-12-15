// SPDX-License-Identifier: GPL-3.0-or-later

//! The work area of the active monitor and the window with the keyboard, from Win32.

#![allow(unsafe_code)]

use std::mem;

use windows_sys::Win32::Foundation::{HWND, LPARAM, POINT, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITOR_DEFAULTTOPRIMARY, MONITORINFO,
    MonitorFromPoint, MonitorFromWindow,
};
use windows_sys::Win32::System::Console::{AttachConsole, FreeConsole, GetConsoleWindow};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{INPUT, INPUT_MOUSE, SendInput};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GA_ROOTOWNER, GWL_EXSTYLE, GetAncestor, GetClassNameW, GetCursorPos,
    GetForegroundWindow, GetWindowLongPtrW, GetWindowThreadProcessId, HWND_TOPMOST, IsWindow,
    IsWindowVisible, MONITORINFOF_PRIMARY, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE,
    SetForegroundWindow, SetWindowLongPtrW, SetWindowPos, WS_EX_NOACTIVATE,
};
use windows_sys::core::BOOL;

use super::{Monitor, ScreenRect, WorkArea};

/// Dots per inch at a scale of 100 %.
const BASE_DPI: f32 = 96.0;

/// Window class of a console. A program that sits in one is reported as its owner, but it
/// is not a window the program drew.
const CONSOLE_WINDOW_CLASS: &str = "ConsoleWindowClass";

pub(super) fn foreground_process_id() -> Option<u32> {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if foreground.is_null() {
        return None;
    }
    process_of(foreground)
}

pub(super) fn console_is_in_front(process: u32) -> bool {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if foreground.is_null() {
        return false;
    }
    console_window_of(process).is_some_and(|console| root_owner(console) == root_owner(foreground))
}

/// Undoes [`AttachConsole()`] when it goes out of scope, on every path.
struct AttachedConsole;

impl Drop for AttachedConsole {
    fn drop(&mut self) {
        // SAFETY: the value exists only after a successful `AttachConsole`, so this process
        // has a console to leave.
        unsafe { FreeConsole() };
    }
}

/// The window of the console `process` is attached to, read by attaching to that console
/// for the moment it takes to ask.
///
/// For a console that Windows Terminal hosts this is the hidden pseudo-console window, which
/// the terminal owns by its own window: that is the link from a shell to the terminal that
/// `ssh` → `cmd.exe` → `explorer.exe` lacks in the chain of parents. `None` when the process
/// has no console, is gone, or when this process already has a console (a process attaches
/// to one at a time; the dialog is built without a console in release).
fn console_window_of(process: u32) -> Option<HWND> {
    // SAFETY: the call takes a process id and fails cleanly for one that has no console.
    if unsafe { AttachConsole(process) } == 0 {
        return None;
    }
    let _attached = AttachedConsole;
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let console = unsafe { GetConsoleWindow() };
    (!console.is_null()).then_some(console)
}

/// The window that owns `window` through any number of owner links, or `window` itself.
fn root_owner(window: HWND) -> HWND {
    // SAFETY: `window` came from the system; one that closed meanwhile makes the call return
    // null, which compares unequal to every live window.
    unsafe { GetAncestor(window, GA_ROOTOWNER) }
}

pub(super) fn take_keyboard() -> bool {
    let Some(window) = own_visible_window() else {
        return false;
    };
    if is_in_front(window) {
        return true;
    }
    // The system lets a process set the foreground window when it received the last input
    // event. An input event that moves nothing and presses nothing satisfies that without
    // the user or any program noticing it. No key is pressed, not even Alt: a security tool
    // must not type into the program in front, and the empty event was enough in every
    // terminal and console tried.
    // SAFETY: an all-zero INPUT is a valid value of this plain C struct.
    let mut nothing: INPUT = unsafe { mem::zeroed() };
    nothing.r#type = INPUT_MOUSE;
    send(&[nothing]);
    set_in_front(window)
}

/// Asks for `window` to be the foreground window and reports whether it now is. The
/// system's own answer is not used: it says "done" when it only flashed the taskbar.
fn set_in_front(window: HWND) -> bool {
    // SAFETY: `window` is a handle `EnumWindows` reported; one that closed meanwhile makes
    // the call fail.
    unsafe { SetForegroundWindow(window) };
    is_in_front(window)
}

fn is_in_front(window: HWND) -> bool {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    unsafe { GetForegroundWindow() == window }
}

fn send(inputs: &[INPUT]) {
    let (Ok(count), Ok(size)) = (u32::try_from(inputs.len()), i32::try_from(size_of::<INPUT>()))
    else {
        return;
    };
    // SAFETY: `inputs` is `count` readable INPUT values of the size given.
    unsafe { SendInput(count, inputs.as_ptr(), size) };
}

fn process_of(window: HWND) -> Option<u32> {
    let mut process = 0_u32;
    // SAFETY: `window` came from the system and `process` is a writable u32.
    unsafe { GetWindowThreadProcessId(window, &raw mut process) };
    (process != 0).then_some(process)
}

/// What [`visit_window`] looks for and where it leaves what it found.
struct WindowSearch {
    process: u32,
    found: HWND,
}

/// The first visible top-level window this process drew.
fn own_visible_window() -> Option<HWND> {
    // SAFETY: the call takes no arguments.
    let process = unsafe { GetCurrentProcessId() };
    let mut search = WindowSearch { process, found: std::ptr::null_mut() };
    // SAFETY: `visit_window` matches the callback signature, and `search` outlives the
    // call, which is the only time the callback runs.
    unsafe { EnumWindows(Some(visit_window), &raw mut search as LPARAM) };
    (!search.found.is_null()).then_some(search.found)
}

/// `EnumWindows` callback: stops at the first visible window of the searched process that
/// is not a console.
unsafe extern "system" fn visit_window(window: HWND, parameter: LPARAM) -> BOOL {
    // SAFETY: `parameter` is the `WindowSearch` that `own_visible_window` passed, alive and
    // not otherwise accessed for the duration of `EnumWindows`.
    let search = unsafe { &mut *(parameter as *mut WindowSearch) };
    // SAFETY: `window` is a live handle for the duration of the callback.
    let visible = unsafe { IsWindowVisible(window) } != 0;
    if !visible || process_of(window) != Some(search.process) || is_console(window) {
        return 1;
    }
    search.found = window;
    0
}

fn is_console(window: HWND) -> bool {
    let mut class = [0_u16; 64];
    let Ok(capacity) = i32::try_from(class.len()) else {
        return false;
    };
    // SAFETY: `class` is writable for `capacity` code units.
    let length = unsafe { GetClassNameW(window, class.as_mut_ptr(), capacity) };
    let name = usize::try_from(length).ok().and_then(|length| class.get(..length));
    name.is_some_and(|name| String::from_utf16_lossy(name) == CONSOLE_WINDOW_CLASS)
}

pub(super) fn active_work_area() -> Option<WorkArea> {
    let monitor = active_monitor();
    if monitor.is_null() {
        return None;
    }
    describe_monitor(monitor).map(|monitor| monitor.work)
}

/// The sizes of `monitor`, read from the system. `None` when it cannot be read, such as a
/// monitor unplugged since it was listed.
fn describe_monitor(monitor: HMONITOR) -> Option<Monitor> {
    // SAFETY: an all-zero MONITORINFO is a valid value of this plain C struct.
    let mut info: MONITORINFO = unsafe { mem::zeroed() };
    info.cbSize = u32::try_from(size_of::<MONITORINFO>()).ok()?;
    // SAFETY: `monitor` is a handle the system just returned, and `info` is a writable
    // MONITORINFO whose `cbSize` says so.
    if unsafe { GetMonitorInfoW(monitor, &raw mut info) } == 0 {
        return None;
    }
    let (bounds, work) = (rect_of(info.rcMonitor)?, rect_of(info.rcWork)?);
    Some(Monitor {
        bounds,
        work: WorkArea {
            x: work.x,
            y: work.y,
            width: work.width,
            height: work.height,
            scale: scale_of(monitor),
        },
        primary: info.dwFlags & MONITORINFOF_PRIMARY != 0,
    })
}

/// `rect` as a position and a size; `None` for one whose edges are reversed.
pub(crate) fn rect_of(rect: RECT) -> Option<ScreenRect> {
    Some(ScreenRect {
        x: rect.left,
        y: rect.top,
        width: u32::try_from(rect.right.checked_sub(rect.left)?).ok()?,
        height: u32::try_from(rect.bottom.checked_sub(rect.top)?).ok()?,
    })
}

pub(super) fn monitors() -> Vec<Monitor> {
    let mut found: Vec<Monitor> = Vec::new();
    // SAFETY: `visit_monitor` matches the callback signature, and `found` outlives the call,
    // which is the only time the callback runs. A null device context and clip rectangle
    // list every monitor of the desktop.
    unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(visit_monitor),
            &raw mut found as LPARAM,
        );
    }
    found
}

/// `EnumDisplayMonitors` callback: appends each monitor it can read, and goes on.
unsafe extern "system" fn visit_monitor(
    monitor: HMONITOR,
    _context: HDC,
    _area: *mut RECT,
    parameter: LPARAM,
) -> BOOL {
    // SAFETY: `parameter` is the `Vec` that `monitors` passed, alive and not otherwise
    // accessed for the duration of `EnumDisplayMonitors`.
    let found = unsafe { &mut *(parameter as *mut Vec<Monitor>) };
    found.extend(describe_monitor(monitor));
    1
}

pub(super) fn has_keyboard() -> bool {
    own_visible_window().is_some_and(is_in_front)
}

pub(super) fn set_no_activate(window: u64, no_activate: bool) -> bool {
    let Ok(address) = usize::try_from(window) else { return false };
    // An `HWND` is an opaque number the caller carried as an integer; nothing dereferences it
    // here, and the system validates it.
    let window: HWND = std::ptr::with_exposed_provenance_mut(address);
    // SAFETY: the call takes a handle by value and answers whether it names a window.
    if unsafe { IsWindow(window) } == 0 {
        return false;
    }
    // The extended style is a 32-bit set of flags in a pointer-sized field.
    // SAFETY: `window` names a window, and `GWL_EXSTYLE` is an index it has.
    let style = unsafe { GetWindowLongPtrW(window, GWL_EXSTYLE) };
    let flag = WS_EX_NOACTIVATE as isize;
    let wanted = if no_activate { style | flag } else { style & !flag };
    if wanted != style {
        // SAFETY: as above; only the one flag changes.
        unsafe { SetWindowLongPtrW(window, GWL_EXSTYLE, wanted) };
    }
    if no_activate {
        // Topmost, without moving, resizing or activating it: the banner stays above the
        // program the user is in, and the keyboard stays where it is.
        // SAFETY: `window` names a window; the flags leave its place, size and activation
        // alone, so only the z-order changes.
        unsafe {
            SetWindowPos(
                window,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
            );
        }
    }
    // SAFETY: as above.
    let now = unsafe { GetWindowLongPtrW(window, GWL_EXSTYLE) };
    (now & flag != 0) == no_activate
}

/// The monitor of the window with the keyboard, or of the pointer when no window has it.
/// Either lookup falls back to the primary monitor.
fn active_monitor() -> HMONITOR {
    // SAFETY: the call takes no arguments and returns a window handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if !foreground.is_null() {
        // SAFETY: the handle came from the system; a window that closed meanwhile only
        // makes the call fall back to the primary monitor.
        return unsafe { MonitorFromWindow(foreground, MONITOR_DEFAULTTOPRIMARY) };
    }
    let mut pointer = POINT { x: 0, y: 0 };
    // SAFETY: `pointer` is a writable POINT. On failure it stays at the origin, which is on
    // the primary monitor.
    unsafe { GetCursorPos(&raw mut pointer) };
    // SAFETY: the call takes the point by value.
    unsafe { MonitorFromPoint(pointer, MONITOR_DEFAULTTOPRIMARY) }
}

fn scale_of(monitor: HMONITOR) -> f32 {
    let mut horizontal = 0_u32;
    let mut vertical = 0_u32;
    // SAFETY: `monitor` is a live monitor handle and both out-pointers are writable.
    let result = unsafe {
        GetDpiForMonitor(monitor, MDT_EFFECTIVE_DPI, &raw mut horizontal, &raw mut vertical)
    };
    if result < 0 || horizontal == 0 {
        return 1.0;
    }
    #[expect(clippy::cast_precision_loss, reason = "a DPI value is a small integer")]
    let scale = horizontal as f32 / BASE_DPI;
    scale
}
