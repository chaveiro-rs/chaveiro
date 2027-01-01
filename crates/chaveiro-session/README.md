# chaveiro-session

Tells a program when the user's screen locks, the machine is about to sleep, or the session
is ending, so it can forget or re-lock secrets. One callback and the same five events on
every supported OS:

```rust
use chaveiro_session::{SessionEvent, SessionMonitor};

let monitor = SessionMonitor::start(|event| match event {
    SessionEvent::Locked | SessionEvent::Suspending | SessionEvent::Ending => lock_all_keys(),
    SessionEvent::Unlocked | SessionEvent::Resumed => {}
})?;
// Events arrive on a background thread until `monitor` is dropped.
```

The callback runs one event at a time, in order. Every `Locked` and `Suspending` reaches it,
even when the last state was the same: an unlock in between may go unreported, and a dropped
lock would leave secrets in use. So one lock that two sources report (logind's `Lock` signal
and its `LockedHint`) may run it twice. A repeated `Unlocked` or `Resumed` (the two Windows
resume notifications) runs it once.

- **Windows**: a hidden top-level window (never shown, kept off the taskbar) registered with
  `WTSRegisterSessionNotification` and `RegisterSuspendResumeNotification`. It receives
  `WM_WTSSESSION_CHANGE`, `WM_POWERBROADCAST` and `WM_ENDSESSION`. A message-only window
  would miss the last two. A Remote Desktop disconnect and fast user switching to another
  user disconnect the session from its display, and are reported as `Locked`; the
  reconnect is reported as `Unlocked`.
- **Linux**: logind on the system bus (`PrepareForSleep`, `PrepareForShutdown`,
  `SessionRemoved`, and the caller's session `Lock`, `Unlock` and `LockedHint`), plus
  `ActiveChanged` from the freedesktop and GNOME screen savers on the session bus. One
  missing bus is fine; `start` fails only when neither is reachable. The session is looked
  up again when logind starts or reports a new or removed one, so a program started before
  the login sees the lock of that session. A bus that hangs up is connected to again, 1
  second later at first and up to 30 seconds after further failures; its events in between
  are lost. The monitor holds a logind `delay` inhibitor for sleep and shutdown, and closes
  it only after the callback for `Suspending` or `Ending` has returned, so logind waits for
  it (up to its `InhibitDelayMaxSec`, 5 seconds by default). It takes a new one on resume.
  `SessionMonitor::suspend_wait` says whether one is held, and why not when it is not.
  A logout has no inhibitor in logind, so `SessionRemoved` does not wait.

The crate has its own small D-Bus client: it connects, authenticates, subscribes, receives
the inhibitor's file descriptor, and decodes signals in either byte order, with every length
bounds-checked. That keeps the dependencies to `libc` on Linux and `windows-sys` on
Windows; macOS declares the few system framework functions it calls and needs no crate.

Events are hints. Another process of the same user can forge them, so use them only to
tighten security: lock on `Locked`, `Suspending` and `Ending`, and never unlock on
`Unlocked` or `Resumed` alone. On Linux, signals that claim to come from logind are
accepted only from the connection that owns `org.freedesktop.login1`.

- **macOS**: one thread running its own CoreFoundation run loop with three sources. Sleep
  and wake come from the IOKit power API (`IORegisterForSystemPower`); each sleep is
  acknowledged after the callback returns and never vetoed. The console user key of the
  SystemConfiguration dynamic store covers fast user switching: losing the console to
  another user or to the login window is `Locked`, getting it back is `Unlocked`. A plain
  screen lock comes from the Darwin notify(3) names loginwindow posts,
  `com.apple.sessionagent.screenIsLocked` and `...screenIsUnlocked`, received on a Mach
  port. The names are undocumented. A CI probe saw loginwindow post the lock name after
  `pmset displaysleepnow` locked the session; nothing has seen the unlock name yet. The
  `com.apple.screenIsLocked` distributed notification is not used: it reaches only the
  main thread's run loop, which a library does not own. macOS has no logout event here; a
  logout shows as the console change. No Objective-C runtime is involved, and nothing
  polls.

Other platforms compile, and `start` returns `io::ErrorKind::Unsupported` there.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
