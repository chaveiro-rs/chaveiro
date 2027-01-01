// SPDX-License-Identifier: GPL-3.0-or-later

//! How a security key's PIN is asked for.
//!
//! A key made with `verify-required` wants its PIN before it signs. The device is spoken to
//! by an [`Authenticator`](super::Authenticator), the user by the agent's dialog, and this is
//! the seam between them: the authenticator hands a [`PinAsker`] a check, the asker shows
//! the question and hands each PIN typed to the check, and the check says whether the device
//! took it.
//!
//! The PIN is only ever a borrowed slice inside the check's call. It is never part of an
//! error, a [`PinQuestion`] or a debug string.

/// What the user is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinQuestion {
    /// How many wrong tries the PIN has left, when the device said. The dialog shows it:
    /// the last tries are the ones to be careful with.
    pub retries: Option<u8>,
    /// Whether the device does not say if it holds the key, so the PIN may go to another one.
    pub may_lack_key: bool,
}

/// What the device made of a PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinCheck {
    /// The device took the PIN.
    Accepted,
    /// The PIN was not right, or cannot be: `message` says what to tell the user, who may
    /// try again. It never contains the PIN.
    Rejected(String),
    /// The question is over: the device cannot be asked again (no tries left, the device
    /// went away). The authenticator reports why.
    Stop,
}

/// How asking ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinAsked {
    /// The last PIN typed was [`PinCheck::Accepted`].
    Done,
    /// The user declined, or the check said [`PinCheck::Stop`].
    Declined,
    /// Nobody answered in time.
    TimedOut,
    /// The client left, or the dialog was withdrawn.
    Cancelled,
    /// The dialog could not be shown or broke its contract, for this reason.
    Failed(String),
}

/// Something that can ask the user for a security key's PIN.
pub trait PinAsker: Send + Sync {
    /// Whether anybody can be asked right now: a dialog can open. When this is false the
    /// authenticator does not touch the device for a PIN and refuses the key with the reason.
    fn can_ask(&self) -> bool;

    /// Shows `question` and passes each PIN typed to `check`, asking again while it answers
    /// [`PinCheck::Rejected`]. `cancelled` returns true once the client has gone.
    fn ask(
        &self,
        question: &PinQuestion,
        cancelled: &dyn Fn() -> bool,
        check: &mut dyn FnMut(&[u8]) -> PinCheck,
    ) -> PinAsked;
}

/// Nobody to ask: what a signature gets when its caller has no dialog to offer.
#[derive(Debug, Clone, Copy, Default)]
pub struct NobodyToAsk;

impl PinAsker for NobodyToAsk {
    fn can_ask(&self) -> bool {
        false
    }

    fn ask(
        &self,
        _question: &PinQuestion,
        _cancelled: &dyn Fn() -> bool,
        _check: &mut dyn FnMut(&[u8]) -> PinCheck,
    ) -> PinAsked {
        PinAsked::Failed("(PIN dialog): expected a dialog to ask in | received: none".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nobody_to_ask_cannot_ask_and_never_calls_the_check() {
        let mut calls = 0;
        let question = PinQuestion { retries: Some(8), may_lack_key: false };
        let asked = NobodyToAsk.ask(&question, &|| false, &mut |_| {
            calls += 1;
            PinCheck::Accepted
        });
        assert!(!NobodyToAsk.can_ask());
        assert!(
            matches!(&asked, PinAsked::Failed(reason) if reason.contains("expected a dialog")),
            "{asked:?}"
        );
        assert_eq!(calls, 0, "(check): expected no call without a dialog");
    }
}
