// SPDX-License-Identifier: MIT OR Apache-2.0

//! The user's answer, the daemon's verdict on it, and why a secret was refused.

use serde::{Deserialize, Serialize};

use crate::wire::{Secret, is_false};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// How the system check of a [`QuickUnlock`] ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum QuickUnlockAnswer {
    /// The user passed and the system signed: the signature, in base64 (standard
    /// alphabet, with padding).
    Signed {
        /// The signature.
        signature: Secret,
    },
    /// The user dismissed the system prompt.
    Cancelled,
    /// The check cannot run now: no Windows Hello set up, a remote session, a locked
    /// security device.
    Unavailable {
        /// Why, in the system's words.
        reason: String,
    },
    /// The credential does not exist: it was deleted, or the system reset it.
    CredentialGone {
        /// Why.
        reason: String,
    },
    /// Anything else, without secret material.
    Failed {
        /// What went wrong.
        reason: String,
    },
    /// The user pressed the button of a [`QuickUnlockMode::UnlockInDaemon`] check. The
    /// prompter ran nothing: the daemon asks the system now, and its verdict is the
    /// outcome.
    Pressed,
}

/// Why the daemon did not take an answer, for the sentences a terminal words itself. The
/// English text of each is in the `message` of [`Verdict::Rejected`] beside it.
///
/// A prompter never sees this on its wire: a field it did not know would fail the verdict
/// and turn a retry into a denial. It finds the reason by the English words of the message
/// ([`Rejection::from_english`]) and words it in its own language, or shows the message as
/// it came. The daemon hands the reason itself to a terminal client, which words it in the
/// language of its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Rejection {
    /// The passphrase of a key did not open it.
    WrongPassphrase,
    /// The master password of a vault or a database did not open it.
    WrongMasterPassword,
    /// The account or the master password of a login was wrong.
    WrongLoginSecret,
    /// The server did not take the one-time code.
    CodeNotAccepted,
    /// The answer holds no master password.
    TypeMasterPassword,
    /// The answer holds no passphrase.
    TypePassphrase,
    /// The answer holds no one-time code.
    TypeCode,
    /// The answer holds no new password.
    TypeNewPassword,
    /// The new password of a database is empty, and the database needs one.
    EmptyNewPassword,
    /// The answer holds no PIN.
    TypePin,
    /// The PIN of a security key or a TPM key did not open it, and the daemon has no count of
    /// the tries left to say (a count makes a sentence of its own, shown in English).
    WrongPin,
    /// The PIN typed is not text.
    PinNotText,
    /// The two PINs of a new TPM key differ.
    PinsDiffer,
    /// A new PIN is too short.
    PinTooShort,
    /// Too many wrong PINs were typed: the master password is left.
    TpmPinWrong,
    /// The quick unlock check answered a second time: only the master password is left.
    QuickUnlockSpent,
    /// A quick unlock opened the vault and the key's gate wants the master password too.
    SecretOwedAfterQuickUnlock,
    /// The user closed Windows Hello.
    HelloCancelled,
    /// The user closed Windows Hello while turning quick unlock on.
    HelloCancelledTryAgain,
    /// Quick unlock turned itself off because it could not be used any more.
    QuickUnlockTurnedOff,
    /// A quick unlock was asked for while it is off.
    QuickUnlockOff,
    /// The vault changed while Windows Hello was open.
    VaultChangedDuringHello,
    /// The user cancelled the Touch ID sheet.
    TouchIdCancelled,
    /// Quick unlock turned itself off because Touch ID no longer opens its key.
    TouchIdTurnedOff,
    /// The vault changed while the Touch ID sheet was open.
    VaultChangedDuringTouchId,
    /// The user closed the dialog that asked for the TPM PIN.
    TpmPinCancelled,
    /// Quick unlock turned itself off because the TPM no longer opens its secret.
    TpmPinTurnedOff,
    /// The vault changed while the TPM PIN was being asked.
    VaultChangedDuringTpmPin,
    /// The server takes no password for this account: it has to use single sign-on.
    SingleSignOnRequired,
    /// A reason from a newer daemon. Its words are in the `message` beside it.
    #[serde(other)]
    Other,
}

impl Rejection {
    /// The reason in English: the `message` the daemon sends beside it. Empty for
    /// [`Rejection::Other`], which the daemon never sends.
    #[must_use]
    pub const fn english(self) -> &'static str {
        match self {
            Self::WrongPassphrase => "Wrong passphrase. Try again.",
            Self::WrongMasterPassword => "Wrong master password. Try again.",
            Self::WrongLoginSecret => "Wrong email or master password. Try again.",
            Self::CodeNotAccepted => "That code was not accepted. Try again.",
            Self::TypeMasterPassword => "Type the master password.",
            Self::TypePassphrase => "Type the passphrase.",
            Self::TypeCode => "Type the code.",
            Self::TypeNewPassword => "Type the new password, twice.",
            Self::EmptyNewPassword => "Type a password: the database needs one.",
            Self::TypePin => "Type the PIN.",
            Self::WrongPin => "Wrong PIN. Try again.",
            Self::PinNotText => "The PIN is not text. Try again.",
            Self::PinsDiffer => "The PINs differ. Type the same PIN again.",
            Self::PinTooShort => "A PIN needs at least 6 characters.",
            Self::TpmPinWrong => "The TPM did not unlock: the PIN was wrong.",
            Self::QuickUnlockSpent => {
                "Windows Hello answered once already. Type the master password."
            }
            Self::SecretOwedAfterQuickUnlock => {
                "The vault is unlocked. This key also asks for the master password."
            }
            Self::HelloCancelled => "Windows Hello was cancelled.",
            Self::HelloCancelledTryAgain => "Windows Hello was cancelled. Try again.",
            Self::QuickUnlockTurnedOff => "Quick unlock turned off: it could not be used any more.",
            Self::QuickUnlockOff => "Quick unlock is off.",
            Self::VaultChangedDuringHello => "The vault changed while Windows Hello was open.",
            Self::TouchIdCancelled => "Touch ID was cancelled.",
            Self::TouchIdTurnedOff => {
                "Quick unlock turned off: Touch ID no longer opens its key, as after a new \
                 fingerprint. Turn it on again once unlocked."
            }
            Self::VaultChangedDuringTouchId => "The vault changed while Touch ID was open.",
            Self::TpmPinCancelled => "The TPM PIN was not typed.",
            Self::TpmPinTurnedOff => {
                "Quick unlock turned off: this TPM no longer opens its secret, as after it was \
                 cleared. Turn it on again once unlocked."
            }
            Self::VaultChangedDuringTpmPin => "The vault changed while the PIN was asked.",
            Self::SingleSignOnRequired => {
                "This account must use single sign-on. Close this dialog and run \
                 `chaveiro vault login --sso`, with your organization's identifier if the \
                 server needs one."
            }
            Self::Other => "",
        }
    }

    /// The reason whose English words are exactly `message`, if there is one.
    ///
    /// This is how a prompter words a rejection in its own language without a new field on
    /// its wire: an old prompter would refuse a [`Verdict`] with a field it does not know,
    /// and that would turn a retry into a denial. A message that is no reason's words (a
    /// sentence with a number in it, one from a newer daemon) gives `None` and is shown as
    /// it came.
    #[must_use]
    pub fn from_english(message: &str) -> Option<Self> {
        Self::KNOWN.into_iter().find(|reason| reason.english() == message)
    }

    /// Every reason a daemon sends, which is every one but [`Rejection::Other`].
    pub const KNOWN: [Self; 29] = [
        Self::WrongPassphrase,
        Self::WrongMasterPassword,
        Self::WrongLoginSecret,
        Self::CodeNotAccepted,
        Self::TypeMasterPassword,
        Self::TypePassphrase,
        Self::TypeCode,
        Self::TypeNewPassword,
        Self::EmptyNewPassword,
        Self::TypePin,
        Self::WrongPin,
        Self::PinNotText,
        Self::PinsDiffer,
        Self::PinTooShort,
        Self::TpmPinWrong,
        Self::QuickUnlockSpent,
        Self::SecretOwedAfterQuickUnlock,
        Self::HelloCancelled,
        Self::HelloCancelledTryAgain,
        Self::QuickUnlockTurnedOff,
        Self::QuickUnlockOff,
        Self::VaultChangedDuringHello,
        Self::TouchIdCancelled,
        Self::TouchIdTurnedOff,
        Self::VaultChangedDuringTouchId,
        Self::TpmPinCancelled,
        Self::TpmPinTurnedOff,
        Self::VaultChangedDuringTpmPin,
        Self::SingleSignOnRequired,
    ];
}

/// The user's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PromptResponse {
    /// The id of the request being answered.
    pub id: String,
    /// Approve or deny.
    pub decision: Decision,
    /// The passphrase or master password, when the request asked for one and the user
    /// approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    /// The retention the user picked, one of the offered choices. Absent means the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    /// True when the user chose "allow this process for N seconds".
    #[serde(default, skip_serializing_if = "is_false")]
    pub burst: bool,
    /// True when the user chose the signing session of [`PromptRequest::sign_session`].
    ///
    /// Added in version 1 of the contract without a change of number; a prompter sends it
    /// only for a request that carried the offer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sign_session: bool,
    /// How the system check of the request's [`PromptRequest::quick_unlock`] ended. Absent
    /// when the request had none, and for an unlock the user answered with the password.
    /// An unlock answered by the check carries no [`PromptResponse::secret`].
    ///
    /// Added in version 1 of the contract without a change of number; a prompter sends it
    /// only for a request that carried a [`QuickUnlock`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<QuickUnlockAnswer>,
}

/// The user's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Go ahead.
    Approve,
    /// Refuse.
    Deny,
}

/// The daemon's reply to a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Verdict {
    /// The response was applied. The prompter exits.
    Accepted,
    /// The secret was wrong. The prompter shows `message` and asks again.
    Rejected {
        /// Text for the user, such as "Wrong passphrase".
        message: String,
        /// Why, for a daemon to hand to a terminal client that words it in its own language.
        /// Never on the wire to a prompter: [`Verdict`] is read and written as before, and
        /// a prompter words `message` by [`Rejection::from_english`].
        #[serde(skip)]
        reason: Option<Rejection>,
    },
    /// The request no longer needs an answer: the requester went away or the deadline
    /// passed. The prompter exits.
    Cancelled,
}

#[cfg(test)]
mod tests;
