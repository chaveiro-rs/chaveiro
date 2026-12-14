// SPDX-License-Identifier: MIT OR Apache-2.0

//! Windows: a hidden top-level window that receives session, power and end-session messages.
//!
//! The window is top-level rather than message-only (`HWND_MESSAGE`): message-only windows
//! get no broadcasts, and `WM_QUERYENDSESSION`/`WM_ENDSESSION` reach top-level windows only.
//! A console process that loads user32 also stops receiving `CTRL_LOGOFF_EVENT` and
//! `CTRL_SHUTDOWN_EVENT`, and a hidden window is what Microsoft documents in their place.
//! The window never gets `WS_VISIBLE`, and `WS_EX_TOOLWINDOW` keeps it out of the taskbar
//! and Alt+Tab.
//!
//! - `WTSRegisterSessionNotification` sends `WM_WTSSESSION_CHANGE` (lock, unlock, logoff,
//!   and the console or Remote Desktop disconnects and connects, which count as lock and
//!   unlock).
//! - `RegisterSuspendResumeNotification` sends `WM_POWERBROADCAST` for suspend and resume,
//!   modern standby included.
//! - `WM_ENDSESSION` arrives on its own; the callback runs before the window procedure
//!   returns, because the session may end right after.

#![allow(unsafe_code)]

use std::cell::RefCell;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Power::{
    HPOWERNOTIFY, RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
};
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DEVICE_NOTIFY_WINDOW_HANDLE, DefWindowProcW, DestroyWindow, DispatchMessageW,
    GetMessageW, MSG, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND, PBT_APMSUSPEND,
    PostThreadMessageW, RegisterClassExW, UnregisterClassW, WM_APP, WM_CLOSE, WM_ENDSESSION,
    WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSEXW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    WS_POPUP, WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT, WTS_REMOTE_CONNECT,
    WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK, WTS_SESSION_LOGOFF, WTS_SESSION_UNLOCK,
};

use crate::SessionEvent;
use crate::delivery::Delivery;

/// Posted by `Drop` to wake the message loop. The loop stops on the `stop` flag, not on
/// this message, so another process that posts it achieves nothing.
const WAKE_MESSAGE: u32 = WM_APP + 0x5E5;
/// Posting fails only while the thread's queue is full (10,000 messages).
const WAKE_ATTEMPTS: u32 = 50;
const WAKE_RETRY: Duration = Duration::from_millis(10);

pub(crate) struct Monitor {
    thread: Option<JoinHandle<()>>,
    thread_id: u32,
    stop: Arc<AtomicBool>,
    #[cfg(test)]
    window: usize,
}

/// What the monitor thread reports once its window is ready.
struct Started {
    thread_id: u32,
    #[cfg(test)]
    window: usize,
}

thread_local! {
    /// The delivery of the monitor whose window lives on this thread. Keeping it here spares
    /// the window procedure a raw pointer in the window's user data.
    static DELIVERY: RefCell<Option<Arc<Delivery>>> = const { RefCell::new(None) };
}

impl Monitor {
    /// Windows gives a `PBT_APMSUSPEND` handler a short while before it sleeps.
    pub(crate) fn suspend_wait_reader(&self) -> crate::SuspendWaitReader {
        crate::SuspendWaitReader::new(crate::SuspendWait::Notification)
    }

    pub(crate) fn start(delivery: Arc<Delivery>) -> io::Result<Monitor> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (ready_sender, ready) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("chaveiro-session".to_owned())
            .spawn(move || run_monitor_thread(delivery, &thread_stop, &ready_sender))?;
        match ready.recv() {
            Ok(Ok(started)) => Ok(Monitor {
                thread: Some(thread),
                thread_id: started.thread_id,
                stop,
                #[cfg(test)]
                window: started.window,
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(io::Error::other(
                    "(monitor thread): expected a ready window | received: the thread exited",
                ))
            }
        }
    }

    #[cfg(test)]
    fn window(&self) -> HWND {
        std::ptr::with_exposed_provenance_mut(self.window)
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The JoinHandle keeps the thread object open, so its ID cannot be handed to another
        // thread before the join below.
        let woken = (0..WAKE_ATTEMPTS).any(|attempt| {
            if attempt > 0 {
                thread::sleep(WAKE_RETRY);
            }
            // SAFETY: PostThreadMessageW takes plain values.
            unsafe { PostThreadMessageW(self.thread_id, WAKE_MESSAGE, 0, 0) != 0 }
        });
        if let Some(thread) = self.thread.take() {
            // Without the wake the join could hang; the thread then stops at its next
            // message instead. A callback that drops the monitor runs on the monitor thread,
            // which cannot join itself; it exits once the callback returns.
            if woken && thread.thread().id() != thread::current().id() {
                let _ = thread.join();
            }
        }
    }
}

fn run_monitor_thread(
    delivery: Arc<Delivery>,
    stop: &AtomicBool,
    ready: &mpsc::Sender<io::Result<Started>>,
) {
    DELIVERY.set(Some(delivery));
    match HiddenWindow::create() {
        Ok(hidden) => {
            // SAFETY: GetCurrentThreadId has no preconditions.
            let thread_id = unsafe { GetCurrentThreadId() };
            let started = Started {
                thread_id,
                #[cfg(test)]
                window: hidden.window.0.expose_provenance(),
            };
            if ready.send(Ok(started)).is_ok() {
                pump_messages(stop);
            }
            // Teardown happens here, on the thread that owns the window.
            drop(hidden);
        }
        Err(error) => {
            let _ = ready.send(Err(error));
        }
    }
    DELIVERY.set(None);
}

fn pump_messages(stop: &AtomicBool) {
    let mut message = MSG::default();
    loop {
        // SAFETY: `message` is a writable MSG, and a null window selects every message for
        // this thread.
        let result = unsafe { GetMessageW(&mut message, std::ptr::null_mut(), 0, 0) };
        if result == -1 || stop.load(Ordering::SeqCst) {
            return;
        }
        // 0 is WM_QUIT. Only `Drop` ends the monitor, so a WM_QUIT posted by someone else is
        // ignored like any other stray message.
        if result != 0 {
            // SAFETY: GetMessageW filled `message`.
            unsafe { DispatchMessageW(&message) };
        }
    }
}

extern "system" fn window_procedure(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(event) = translate(message, wparam) {
        let delivery = DELIVERY
            .try_with(|slot| slot.try_borrow().ok().and_then(|delivery| delivery.clone()))
            .ok()
            .flatten();
        if let Some(delivery) = delivery {
            delivery.deliver(event);
        }
    }
    match message {
        // TRUE acknowledges a power event.
        WM_POWERBROADCAST => 1,
        // The callback has already run; the session may end as soon as this returns.
        WM_ENDSESSION => 0,
        // Only `Drop` stops the monitor: a destroyed window would silently end the events.
        WM_CLOSE => 0,
        // SAFETY: the arguments are exactly the ones this procedure was called with.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
    }
}

/// The event a window message reports, if any.
fn translate(message: u32, wparam: WPARAM) -> Option<SessionEvent> {
    match message {
        WM_WTSSESSION_CHANGE => translate_session_change(u32::try_from(wparam).ok()?),
        WM_POWERBROADCAST => match u32::try_from(wparam).ok()? {
            PBT_APMSUSPEND => Some(SessionEvent::Suspending),
            // Every resume sends PBT_APMRESUMEAUTOMATIC; one caused by user input follows it
            // with PBT_APMRESUMESUSPEND, which the delivery filter collapses.
            PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND => Some(SessionEvent::Resumed),
            _ => None,
        },
        // wParam FALSE means the shutdown or logoff was cancelled.
        WM_ENDSESSION if wparam != 0 => Some(SessionEvent::Ending),
        _ => None,
    }
}

/// The event a `WM_WTSSESSION_CHANGE` status code reports, if any.
///
/// A session that loses its terminal, by a Remote Desktop disconnect or by fast user
/// switching (which disconnects the console session), no longer has the user in front of
/// it, so it counts as locked. Windows may also send `WTS_SESSION_LOCK` around a disconnect;
/// the delivery filter drops that repeat.
///
/// A reconnect counts as unlocked even if the session comes back at the lock screen. It has
/// to: otherwise the filter would still hold "locked" after a reconnect that sends no
/// `WTS_SESSION_UNLOCK`, and would drop the next real lock as a repeat. Consumers never
/// unlock on [`SessionEvent::Unlocked`] alone, so the early report costs nothing.
fn translate_session_change(status: u32) -> Option<SessionEvent> {
    match status {
        WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT => {
            Some(SessionEvent::Locked)
        }
        WTS_SESSION_UNLOCK | WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT => {
            Some(SessionEvent::Unlocked)
        }
        WTS_SESSION_LOGOFF => Some(SessionEvent::Ending),
        _ => None,
    }
}

/// The window and its registrations. Fields drop in declaration order, which is the
/// teardown order: notifications, then the window, then its class.
struct HiddenWindow {
    _power: SuspendResumeRegistration,
    _session: SessionRegistration,
    #[cfg_attr(not(test), expect(dead_code, reason = "held for its Drop"))]
    window: Window,
    _class: WindowClass,
}

impl HiddenWindow {
    fn create() -> io::Result<HiddenWindow> {
        let class = WindowClass::register()?;
        let window = Window::create(&class)?;
        let session = SessionRegistration::register(window.0)?;
        let power = SuspendResumeRegistration::register(window.0)?;
        Ok(HiddenWindow { _power: power, _session: session, window, _class: class })
    }
}

/// A window class named uniquely, so several monitors can run in one process.
struct WindowClass {
    name: Vec<u16>,
    instance: HINSTANCE,
}

impl WindowClass {
    fn register() -> io::Result<WindowClass> {
        static NEXT_CLASS: AtomicU32 = AtomicU32::new(0);
        let label = format!(
            "chaveiro-session-{}-{}",
            std::process::id(),
            NEXT_CLASS.fetch_add(1, Ordering::Relaxed)
        );
        let name: Vec<u16> = label.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: a null name selects the executable's module and has no other precondition.
        let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
        let class = WNDCLASSEXW {
            cbSize: u32::try_from(size_of::<WNDCLASSEXW>()).unwrap_or(u32::MAX),
            lpfnWndProc: Some(window_procedure),
            hInstance: instance,
            lpszClassName: name.as_ptr(),
            ..WNDCLASSEXW::default()
        };
        // SAFETY: `class` is initialized, and its NUL-terminated name outlives the call.
        let atom = unsafe { RegisterClassExW(&class) };
        if atom == 0 {
            return Err(os_error("RegisterClassExW", &format!("window class {label} registered")));
        }
        Ok(WindowClass { name, instance })
    }
}

impl Drop for WindowClass {
    fn drop(&mut self) {
        // SAFETY: the class was registered with this name and instance, and its window has
        // been destroyed.
        unsafe { UnregisterClassW(self.name.as_ptr(), self.instance) };
    }
}

/// A hidden, inactive top-level window.
struct Window(HWND);

impl Window {
    fn create(class: &WindowClass) -> io::Result<Window> {
        // SAFETY: the class is registered for `class.instance`, its name is NUL-terminated
        // and serves as the title too; no parent, menu or creation data is passed.
        let window = unsafe {
            CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class.name.as_ptr(),
                class.name.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                class.instance,
                std::ptr::null(),
            )
        };
        if window.is_null() {
            return Err(os_error("CreateWindowExW", "a hidden top-level window"));
        }
        Ok(Window(window))
    }
}

impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: the window was created on this thread and is destroyed once.
        unsafe { DestroyWindow(self.0) };
    }
}

/// `WM_WTSSESSION_CHANGE` for the window's own session.
struct SessionRegistration(HWND);

impl SessionRegistration {
    fn register(window: HWND) -> io::Result<SessionRegistration> {
        // SAFETY: `window` is a live window owned by this thread.
        let ok = unsafe { WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) };
        if ok == 0 {
            return Err(os_error("WTSRegisterSessionNotification", "session notifications"));
        }
        Ok(SessionRegistration(window))
    }
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        // SAFETY: the window is still alive and was registered exactly once.
        unsafe { WTSUnRegisterSessionNotification(self.0) };
    }
}

/// `WM_POWERBROADCAST` for suspend and resume.
struct SuspendResumeRegistration(HPOWERNOTIFY);

impl SuspendResumeRegistration {
    fn register(window: HWND) -> io::Result<SuspendResumeRegistration> {
        // SAFETY: with DEVICE_NOTIFY_WINDOW_HANDLE the recipient is a window handle, and
        // `window` is a live window owned by this thread.
        let registration =
            unsafe { RegisterSuspendResumeNotification(window, DEVICE_NOTIFY_WINDOW_HANDLE) };
        if registration == 0 {
            return Err(os_error(
                "RegisterSuspendResumeNotification",
                "suspend and resume notifications",
            ));
        }
        Ok(SuspendResumeRegistration(registration))
    }
}

impl Drop for SuspendResumeRegistration {
    fn drop(&mut self) {
        // SAFETY: the handle came from RegisterSuspendResumeNotification and is released once.
        unsafe { UnregisterSuspendResumeNotification(self.0) };
    }
}

fn os_error(function: &str, expected: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("({function}): expected {expected} | received: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{drop_promptly, expect_events, expect_no_more_events, record_events};
    use SessionEvent::{Ending, Locked, Resumed, Suspending, Unlocked};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        ENDSESSION_LOGOFF, GA_PARENT, GWL_EXSTYLE, GetAncestor, GetDesktopWindow, GetWindowLongW,
        IsWindowVisible, PBT_APMPOWERSTATUSCHANGE, PostMessageW, SendMessageW, WM_QUERYENDSESSION,
        WM_QUIT, WTS_SESSION_LOGON, WTS_SESSION_REMOTE_CONTROL,
    };

    /// Documented for `WM_WTSSESSION_CHANGE` but missing from windows-sys.
    const WTS_SESSION_DESKTOP_READY: u32 = 0xF;

    /// Stands in for the session manager: posts `WM_WTSSESSION_CHANGE` the way Windows does
    /// to a window registered with `WTSRegisterSessionNotification`.
    struct FakeSessionManager {
        window: HWND,
    }

    impl FakeSessionManager {
        fn for_monitor(monitor: &Monitor) -> FakeSessionManager {
            FakeSessionManager { window: monitor.window() }
        }

        fn notify(&self, status: u32) {
            post(self.window, WM_WTSSESSION_CHANGE, status);
        }
    }

    fn start_recording() -> (Monitor, mpsc::Receiver<SessionEvent>) {
        let (delivery, events) = record_events();
        (Monitor::start(delivery).unwrap(), events)
    }

    fn post(window: HWND, message: u32, wparam: u32) {
        // SAFETY: PostMessageW takes plain values; the window belongs to a live monitor.
        let ok = unsafe { PostMessageW(window, message, wparam as WPARAM, 0) };
        assert_ne!(ok, 0, "(PostMessageW {message:#x}): {}", io::Error::last_os_error());
    }

    #[test]
    fn messages_translate_to_events() {
        let cases = [
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as WPARAM, Some(Locked)),
            (WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK as WPARAM, Some(Unlocked)),
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF as WPARAM, Some(Ending)),
            (WM_WTSSESSION_CHANGE, WTS_REMOTE_DISCONNECT as WPARAM, Some(Locked)),
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGON as WPARAM, None),
            (WM_POWERBROADCAST, PBT_APMSUSPEND as WPARAM, Some(Suspending)),
            (WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC as WPARAM, Some(Resumed)),
            (WM_POWERBROADCAST, PBT_APMRESUMESUSPEND as WPARAM, Some(Resumed)),
            (WM_POWERBROADCAST, PBT_APMPOWERSTATUSCHANGE as WPARAM, None),
            (WM_ENDSESSION, 1, Some(Ending)),
            (WM_ENDSESSION, 0, None),
            (WM_QUERYENDSESSION, 0, None),
            (WM_CLOSE, 0, None),
            // A wParam beyond u32 is no known code.
            (WM_WTSSESSION_CHANGE, usize::MAX, None),
        ];
        for (message, wparam, expected) in cases {
            assert_eq!(
                translate(message, wparam),
                expected,
                "(translate): message {message:#x}, wParam {wparam:#x}"
            );
        }
    }

    #[test]
    fn session_change_codes_translate_to_events() {
        let cases = [
            (WTS_CONSOLE_CONNECT, Some(Unlocked)),
            (WTS_CONSOLE_DISCONNECT, Some(Locked)),
            (WTS_REMOTE_CONNECT, Some(Unlocked)),
            (WTS_REMOTE_DISCONNECT, Some(Locked)),
            (WTS_SESSION_LOGON, None),
            (WTS_SESSION_LOGOFF, Some(Ending)),
            (WTS_SESSION_LOCK, Some(Locked)),
            (WTS_SESSION_UNLOCK, Some(Unlocked)),
            (WTS_SESSION_REMOTE_CONTROL, None),
            (WTS_SESSION_DESKTOP_READY, None),
        ];
        for (status, expected) in cases {
            assert_eq!(
                translate_session_change(status),
                expected,
                "(session event): expected {expected:?} | received status {status:#x}"
            );
        }
    }

    #[test]
    fn remote_disconnect_then_lock_reports_one_lock_and_reconnect_rearms_it() {
        let (monitor, events) = start_recording();
        let session_manager = FakeSessionManager::for_monitor(&monitor);
        session_manager.notify(WTS_REMOTE_DISCONNECT);
        session_manager.notify(WTS_SESSION_LOCK);
        // A reconnect that sends no WTS_SESSION_UNLOCK must still let the next lock through.
        session_manager.notify(WTS_REMOTE_CONNECT);
        session_manager.notify(WTS_SESSION_LOCK);
        expect_events(&events, &[Locked, Unlocked, Locked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn fast_user_switching_reports_lock_and_switch_back_unlock() {
        let (monitor, events) = start_recording();
        let session_manager = FakeSessionManager::for_monitor(&monitor);
        // Switching away locks and disconnects the console session; switching back
        // reconnects and unlocks it.
        session_manager.notify(WTS_SESSION_LOCK);
        session_manager.notify(WTS_CONSOLE_DISCONNECT);
        session_manager.notify(WTS_CONSOLE_CONNECT);
        session_manager.notify(WTS_SESSION_UNLOCK);
        expect_events(&events, &[Locked, Unlocked]);
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn window_is_hidden_top_level_and_off_the_taskbar() {
        let (monitor, _events) = start_recording();
        let window = monitor.window();
        // SAFETY: the window belongs to the live monitor; the queries take plain values.
        let visible = unsafe { IsWindowVisible(window) };
        assert_eq!(visible, 0, "(IsWindowVisible): expected a hidden window");
        // SAFETY: as above.
        let parent = unsafe { GetAncestor(window, GA_PARENT) };
        // SAFETY: GetDesktopWindow has no preconditions.
        let desktop = unsafe { GetDesktopWindow() };
        assert_eq!(parent, desktop, "(GetAncestor): expected a top-level window, not HWND_MESSAGE");
        // SAFETY: as above.
        let extended_style = unsafe { GetWindowLongW(window, GWL_EXSTYLE) } as u32;
        assert_ne!(extended_style & WS_EX_TOOLWINDOW, 0, "received style {extended_style:#x}");
        drop_promptly(monitor);
    }

    #[test]
    fn posted_messages_arrive_in_order_without_repeats_and_drop_joins_promptly() {
        let (monitor, events) = start_recording();
        let window = monitor.window();
        post(window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        post(window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        post(window, WM_POWERBROADCAST, PBT_APMSUSPEND);
        post(window, WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC);
        post(window, WM_POWERBROADCAST, PBT_APMRESUMESUSPEND);
        post(window, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
        expect_events(&events, &[Locked, Suspending, Resumed, Unlocked]);
        // The repeats were posted before the last event, so they would have arrived by now.
        expect_no_more_events(&events);
        drop_promptly(monitor);
    }

    #[test]
    fn end_session_callback_runs_before_the_window_procedure_returns() {
        let (monitor, events) = start_recording();
        let window = monitor.window();
        // SAFETY: SendMessageW takes plain values and returns once the monitor thread has
        // processed the message.
        unsafe { SendMessageW(window, WM_ENDSESSION, 0, 0) };
        assert_eq!(events.try_recv().ok(), None, "(WM_ENDSESSION FALSE): expected no event");
        // SAFETY: as above.
        unsafe { SendMessageW(window, WM_ENDSESSION, 1, ENDSESSION_LOGOFF as LPARAM) };
        assert_eq!(
            events.try_recv().ok(),
            Some(Ending),
            "(WM_ENDSESSION TRUE): expected Ending before SendMessageW returned"
        );
        drop_promptly(monitor);
    }

    #[test]
    fn close_quit_and_foreign_wake_messages_do_not_stop_the_monitor() {
        let (monitor, events) = start_recording();
        let window = monitor.window();
        post(window, WM_CLOSE, 0);
        for message in [WAKE_MESSAGE, WM_QUIT] {
            // SAFETY: PostThreadMessageW takes plain values.
            let ok = unsafe { PostThreadMessageW(monitor.thread_id, message, 0, 0) };
            assert_ne!(ok, 0, "(PostThreadMessageW {message:#x}): {}", io::Error::last_os_error());
        }
        post(window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        expect_events(&events, &[Locked]);
        drop_promptly(monitor);
    }

    #[test]
    fn several_monitors_run_side_by_side() {
        let (first, first_events) = start_recording();
        let (second, second_events) = start_recording();
        assert_ne!(first.window(), second.window());
        post(first.window(), WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        post(second.window(), WM_POWERBROADCAST, PBT_APMSUSPEND);
        expect_events(&first_events, &[Locked]);
        expect_events(&second_events, &[Suspending]);
        drop_promptly(first);
        drop_promptly(second);
    }

    #[test]
    fn callback_may_drop_its_own_monitor() {
        let slot = Arc::new(std::sync::Mutex::new(None::<Monitor>));
        let (dropped, dropped_in_callback) = mpsc::channel();
        let callback_slot = Arc::clone(&slot);
        let delivery = Delivery::new(move |_| {
            drop(callback_slot.lock().unwrap().take());
            let _ = dropped.send(());
        });
        let monitor = Monitor::start(delivery).unwrap();
        let window = monitor.window();
        *slot.lock().unwrap() = Some(monitor);
        post(window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        assert!(
            dropped_in_callback.recv_timeout(crate::test_support::PATIENCE).is_ok(),
            "(Drop in callback): expected the callback to finish | received: timeout"
        );
    }

    #[test]
    fn public_monitor_starts_and_stops() {
        let monitor = crate::SessionMonitor::start(|_| {}).unwrap();
        assert_eq!(format!("{monitor:?}"), "SessionMonitor { .. }");
        assert_eq!(monitor.suspend_wait(), crate::SuspendWait::Notification);
        drop(monitor);
    }
}
