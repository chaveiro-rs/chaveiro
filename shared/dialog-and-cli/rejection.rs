// SPDX-License-Identifier: GPL-3.0-or-later

//! Why an answer was refused, in words, for the approval dialog and the command line.
//!
//! Each of them includes this file by path: the text goes through the catalog of the
//! program that compiles it, so it cannot live in a library crate.

use chaveiro_i18n::tr;
use chaveiro_prompt_proto::Rejection;

/// `rejection` in the language of the process, or `None` for a reason this program does not
/// know.
pub(crate) fn rejection_words(rejection: &Rejection) -> Option<String> {
    // One call of `tr!` per sentence: the catalogs are built from the literals.
    Some(match rejection {
        Rejection::WrongPassphrase => tr!("Wrong passphrase. Try again.").to_owned(),
        Rejection::WrongMasterPassword => tr!("Wrong master password. Try again.").to_owned(),
        Rejection::WrongLoginSecret => tr!("Wrong email or master password. Try again.").to_owned(),
        Rejection::CodeNotAccepted => tr!("That code was not accepted. Try again.").to_owned(),
        Rejection::TypeMasterPassword => tr!("Type the master password.").to_owned(),
        Rejection::TypePassphrase => tr!("Type the passphrase.").to_owned(),
        Rejection::TypeCode => tr!("Type the code.").to_owned(),
        Rejection::TypeNewPassword => tr!("Type the new password, twice.").to_owned(),
        Rejection::EmptyNewPassword => tr!("Type a password: the database needs one.").to_owned(),
        Rejection::TypePin => tr!("Type the PIN.").to_owned(),
        Rejection::WrongPin => tr!("Wrong PIN. Try again.").to_owned(),
        Rejection::PinNotText => tr!("The PIN is not text. Try again.").to_owned(),
        Rejection::PinsDiffer => tr!("The PINs differ. Type the same PIN again.").to_owned(),
        Rejection::QuickUnlockSpent => {
            tr!("Windows Hello answered once already. Type the master password.").to_owned()
        }
        Rejection::SecretOwedAfterQuickUnlock => {
            tr!("The vault is unlocked. This key also asks for the master password.").to_owned()
        }
        Rejection::HelloCancelled => tr!("Windows Hello was cancelled.").to_owned(),
        Rejection::HelloCancelledTryAgain => {
            tr!("Windows Hello was cancelled. Try again.").to_owned()
        }
        Rejection::QuickUnlockTurnedOff => {
            tr!("Quick unlock turned off: it could not be used any more.").to_owned()
        }
        Rejection::QuickUnlockOff => tr!("Quick unlock is off.").to_owned(),
        Rejection::VaultChangedDuringHello => {
            tr!("The vault changed while Windows Hello was open.").to_owned()
        }
        Rejection::TouchIdCancelled => tr!("Touch ID was cancelled.").to_owned(),
        Rejection::TouchIdTurnedOff => tr!(
            "Quick unlock turned off: Touch ID no longer opens its key, as after a new fingerprint. Turn it on again once unlocked."
        )
        .to_owned(),
        Rejection::VaultChangedDuringTouchId => {
            tr!("The vault changed while Touch ID was open.").to_owned()
        }
        Rejection::TpmPinCancelled => tr!("The TPM PIN was not typed.").to_owned(),
        Rejection::TpmPinTurnedOff => tr!(
            "Quick unlock turned off: this TPM no longer opens its secret, as after it was cleared. Turn it on again once unlocked."
        )
        .to_owned(),
        Rejection::VaultChangedDuringTpmPin => {
            tr!("The vault changed while the PIN was asked.").to_owned()
        }
        Rejection::PinTooShort => tr!("A PIN needs at least 6 characters.").to_owned(),
        Rejection::TpmPinWrong => tr!("The TPM did not unlock: the PIN was wrong.").to_owned(),
        Rejection::SingleSignOnRequired => tr!(
            "This account must use single sign-on. Close this dialog and run `chaveiro vault login --sso`, with your organization's identifier if the server needs one."
        )
        .to_owned(),
        Rejection::Other => return None,
    })
}
