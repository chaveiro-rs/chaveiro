// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the macOS sources mean, kept apart from the FFI so the tests run on every host.
//!
//! Three sources feed the macOS monitor:
//!
//! - IOKit system power messages (`IORegisterForSystemPower`), the documented C API for
//!   sleep and wake.
//! - The console user in the SystemConfiguration dynamic store. Fast user switching hands
//!   the console to another user or to the login window; the dynamic store reports that
//!   through a documented key without the Objective-C runtime that the equivalent
//!   `NSWorkspaceSessionDidResignActiveNotification` would need.
//! - Two Darwin notify(3) names that loginwindow posts when the screen locks and unlocks.
//!   The names are undocumented. Unlike the `com.apple.screenIsLocked` distributed
//!   notification, which reaches only the main thread's run loop, a notify name can be
//!   received on any thread through a Mach port (#61).

use crate::SessionEvent;
use crate::delivery::Delivery;

/// `kIOMessageCanSystemSleep`: idle sleep asks first, and may be vetoed.
pub(crate) const IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xE000_0270;
/// `kIOMessageSystemWillSleep`: sleep is decided; it waits for the acknowledgement.
pub(crate) const IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xE000_0280;
/// `kIOMessageSystemWillNotSleep`: a vetoed idle sleep. Ignored, so only tests name it.
#[cfg(test)]
const IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP: u32 = 0xE000_0290;
/// `kIOMessageSystemHasPoweredOn`: the wake has finished.
pub(crate) const IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xE000_0300;
/// `kIOMessageSystemWillPowerOn`: the wake has started; nothing is reported until it ends.
#[cfg(test)]
const IO_MESSAGE_SYSTEM_WILL_POWER_ON: u32 = 0xE000_0320;

/// The console user `SCDynamicStoreCopyConsoleUser` names at the login window.
const LOGIN_WINDOW_USER: &str = "loginwindow";

/// Acknowledges a power message, as `IOAllowPowerChange` does. The system waits up to 30
/// seconds for it before sleeping anyway, so every message that asks must get one.
pub(crate) trait PowerChangeAcknowledger {
    fn allow_power_change(&self, notification_id: isize);
}

/// Reports what a system power message means and acknowledges it when the system waits for
/// that. The event goes out before the acknowledgement: once acknowledged, the machine may
/// sleep before anything else runs.
///
/// A sleep is never vetoed (`IOCancelPowerChange`); the monitor only watches.
pub(crate) fn handle_power_message(
    message_type: u32,
    notification_id: isize,
    deliver: impl FnOnce(SessionEvent),
    acknowledger: &impl PowerChangeAcknowledger,
) {
    match message_type {
        IO_MESSAGE_CAN_SYSTEM_SLEEP => acknowledger.allow_power_change(notification_id),
        IO_MESSAGE_SYSTEM_WILL_SLEEP => {
            deliver(SessionEvent::Suspending);
            acknowledger.allow_power_change(notification_id);
        }
        IO_MESSAGE_SYSTEM_HAS_POWERED_ON => deliver(SessionEvent::Resumed),
        _ => {}
    }
}

/// Who holds the console, as the dynamic store reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsoleUser {
    /// Nobody is logged in at the console: the login window shows.
    Nobody,
    /// The user with this ID.
    User(u32),
}

impl ConsoleUser {
    /// Reads `SCDynamicStoreCopyConsoleUser`'s answer: no name, or `loginwindow`, means the
    /// login window holds the console.
    pub(crate) fn from_store(name: Option<&str>, user_id: u32) -> ConsoleUser {
        match name {
            None | Some(LOGIN_WINDOW_USER) => ConsoleUser::Nobody,
            Some(_) => ConsoleUser::User(user_id),
        }
    }

    /// The event a console change reports to a process of `own_user_id`. Losing the console,
    /// to another user or to the login window, leaves nobody at this session, as a Windows
    /// console disconnect does, so it counts as locked. Getting it back counts as unlocked,
    /// which re-arms the delivery filter for the next lock; consumers never unlock on it.
    pub(crate) fn event_for(self, own_user_id: u32) -> SessionEvent {
        match self {
            ConsoleUser::User(user_id) if user_id == own_user_id => SessionEvent::Unlocked,
            ConsoleUser::User(_) | ConsoleUser::Nobody => SessionEvent::Locked,
        }
    }
}

/// The notify(3) name loginwindow posts once the screen has locked. A CI probe saw it about
/// eleven seconds after `pmset displaysleepnow`, with the name's state set to 1.
pub(crate) const SCREEN_LOCKED_NAME: &str = "com.apple.sessionagent.screenIsLocked";
/// Its counterpart for the unlock, found in the loginwindow binary. CI cannot unlock a
/// runner's screen, so nothing has seen it posted yet.
pub(crate) const SCREEN_UNLOCKED_NAME: &str = "com.apple.sessionagent.screenIsUnlocked";

/// The notify names a monitor registers for screen lock and unlock. Tests pick names of
/// their own so that a test run never tells the rest of the Mac its screen locked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScreenLockNames {
    pub(crate) locked: &'static str,
    pub(crate) unlocked: &'static str,
}

impl ScreenLockNames {
    /// The names loginwindow posts.
    pub(crate) const SYSTEM: ScreenLockNames =
        ScreenLockNames { locked: SCREEN_LOCKED_NAME, unlocked: SCREEN_UNLOCKED_NAME };
}

/// The tokens `notify_register_mach_port` returned for the two names. Each notify message
/// carries its token as the Mach message ID, which says which name was posted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScreenLockTokens {
    pub(crate) locked: i32,
    pub(crate) unlocked: i32,
}

impl ScreenLockTokens {
    /// The event a notify message with `token` as its ID stands for, if it is one of ours.
    pub(crate) fn event_for(self, token: i32) -> Option<SessionEvent> {
        if token == self.locked {
            Some(SessionEvent::Locked)
        } else if token == self.unlocked {
            Some(SessionEvent::Unlocked)
        } else {
            None
        }
    }
}

/// Delivers what a screen lock notify message stands for. The delivery admits
/// every lock, so a missed or forged unlock cannot make it drop a later lock from this
/// source or the console user one.
pub(crate) fn deliver_screen_lock_message(
    tokens: ScreenLockTokens,
    token: i32,
    delivery: &Delivery,
) {
    if let Some(event) = tokens.event_for(token) {
        delivery.deliver(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SessionEvent::{Locked, Resumed, Unlocked};
    use std::cell::RefCell;
    use std::sync::mpsc;

    /// Stands in for IOKit's root power domain: records each `IOAllowPowerChange`, and the
    /// order of events and acknowledgements.
    #[derive(Default)]
    struct FakePowerManagement {
        log: RefCell<Vec<String>>,
    }

    impl PowerChangeAcknowledger for FakePowerManagement {
        fn allow_power_change(&self, notification_id: isize) {
            self.log.borrow_mut().push(format!("allow {notification_id}"));
        }
    }

    impl FakePowerManagement {
        fn send(&self, message_type: u32, notification_id: isize) -> Vec<String> {
            handle_power_message(
                message_type,
                notification_id,
                |event| self.log.borrow_mut().push(format!("{event:?}")),
                self,
            );
            self.log.take()
        }
    }

    #[test]
    fn will_sleep_reports_suspending_before_allowing_the_sleep() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_SYSTEM_WILL_SLEEP, 7), ["Suspending", "allow 7"]);
    }

    #[test]
    fn can_sleep_is_allowed_without_an_event() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_CAN_SYSTEM_SLEEP, 3), ["allow 3"]);
    }

    #[test]
    fn has_powered_on_reports_resumed_without_an_acknowledgement() {
        let power = FakePowerManagement::default();
        assert_eq!(power.send(IO_MESSAGE_SYSTEM_HAS_POWERED_ON, 9), [format!("{Resumed:?}")]);
    }

    #[test]
    fn other_power_messages_are_ignored() {
        let power = FakePowerManagement::default();
        for message in [IO_MESSAGE_SYSTEM_WILL_NOT_SLEEP, IO_MESSAGE_SYSTEM_WILL_POWER_ON, 0] {
            let log = power.send(message, 1);
            assert!(
                log.is_empty(),
                "(power message {message:#x}): expected nothing | received: {log:?}"
            );
        }
    }

    #[test]
    fn console_user_reads_the_login_window_as_nobody() {
        assert_eq!(ConsoleUser::from_store(None, 0), ConsoleUser::Nobody);
        assert_eq!(ConsoleUser::from_store(Some("loginwindow"), 0), ConsoleUser::Nobody);
        assert_eq!(ConsoleUser::from_store(Some("alice"), 501), ConsoleUser::User(501));
    }

    #[test]
    fn losing_the_console_locks_and_getting_it_back_unlocks() {
        let cases = [
            (ConsoleUser::User(501), Unlocked),
            (ConsoleUser::User(502), Locked),
            (ConsoleUser::Nobody, Locked),
        ];
        for (console, expected) in cases {
            assert_eq!(
                console.event_for(501),
                expected,
                "(console user for uid 501): expected {expected:?} | received console {console:?}"
            );
        }
    }

    const FAKE_TOKENS: ScreenLockTokens = ScreenLockTokens { locked: 4, unlocked: 5 };

    /// A delivery that records what reaches the callback.
    fn recording_delivery() -> (std::sync::Arc<Delivery>, mpsc::Receiver<SessionEvent>) {
        let (sender, receiver) = mpsc::channel();
        let delivery = Delivery::new(move |event| sender.send(event).unwrap());
        (delivery, receiver)
    }

    #[test]
    fn a_console_switch_after_a_screen_lock_still_locks() {
        // Regression: a screen lock used to leave the shared filter locked, so the console
        // source's lock that followed a missed unlock was dropped as a repeat.
        let (delivery, events) = recording_delivery();
        deliver_screen_lock_message(FAKE_TOKENS, 4, &delivery);
        delivery.deliver(ConsoleUser::Nobody.event_for(501));
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [Locked, Locked],
            "(screen lock, then the console lost to the login window): expected both locks"
        );
    }

    #[test]
    fn forged_lock_and_unlock_posts_cannot_suppress_a_console_lock() {
        // Another process of the user can post either name. Whatever it posts, losing the
        // console afterwards must still lock.
        let (delivery, events) = recording_delivery();
        deliver_screen_lock_message(FAKE_TOKENS, 4, &delivery);
        deliver_screen_lock_message(FAKE_TOKENS, 5, &delivery);
        deliver_screen_lock_message(FAKE_TOKENS, 4, &delivery);
        delivery.deliver(ConsoleUser::User(502).event_for(501));
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [Locked, Unlocked, Locked, Locked],
            "(forged lock, forged unlock, forged lock, switch to uid 502): expected the \
             switch's Locked last"
        );
    }

    #[test]
    fn screen_lock_tokens_name_their_events_and_nothing_else() {
        let cases = [(4, Some(Locked)), (5, Some(Unlocked)), (6, None), (0, None), (-1, None)];
        for (token, expected) in cases {
            assert_eq!(
                FAKE_TOKENS.event_for(token),
                expected,
                "(token {token} against {FAKE_TOKENS:?}): expected {expected:?}"
            );
        }
    }

    #[test]
    fn system_names_are_loginwindows_session_agent_names() {
        assert_eq!(ScreenLockNames::SYSTEM.locked, "com.apple.sessionagent.screenIsLocked");
        assert_eq!(ScreenLockNames::SYSTEM.unlocked, "com.apple.sessionagent.screenIsUnlocked");
    }

    #[test]
    fn a_screen_lock_after_a_missed_unlock_still_locks() {
        let (delivery, events) = recording_delivery();
        for token in [4, 4, 5, 5, 4, 99] {
            deliver_screen_lock_message(FAKE_TOKENS, token, &delivery);
        }
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [Locked, Locked, Unlocked, Locked],
            "(tokens 4 4 5 5 4 99): expected every lock, one unlock, the stray token dropped"
        );
    }

    #[test]
    fn a_console_unlock_after_a_screen_unlock_is_dropped_as_a_repeat() {
        // Switching back to this user can report the unlock from both sources.
        let (delivery, events) = recording_delivery();
        deliver_screen_lock_message(FAKE_TOKENS, 4, &delivery);
        deliver_screen_lock_message(FAKE_TOKENS, 5, &delivery);
        delivery.deliver(ConsoleUser::User(501).event_for(501));
        delivery.deliver(ConsoleUser::Nobody.event_for(501));
        assert_eq!(
            events.try_iter().collect::<Vec<_>>(),
            [Locked, Unlocked, Locked],
            "(screen lock, screen unlock, console back, console lost): expected one Unlocked"
        );
    }
}
