// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[test]
fn each_quick_unlock_outcome_has_a_stable_wire_form() {
    let answers = [
        (
            QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) },
            serde_json::json!({ "outcome": "signed", "signature": "c2lnbmVk" }),
        ),
        (QuickUnlockAnswer::Cancelled, serde_json::json!({ "outcome": "cancelled" })),
        (
            QuickUnlockAnswer::Unavailable { reason: "remote session".into() },
            serde_json::json!({ "outcome": "unavailable", "reason": "remote session" }),
        ),
        (
            QuickUnlockAnswer::CredentialGone { reason: "deleted".into() },
            serde_json::json!({ "outcome": "credential-gone", "reason": "deleted" }),
        ),
        (
            QuickUnlockAnswer::Failed { reason: "no camera".into() },
            serde_json::json!({ "outcome": "failed", "reason": "no camera" }),
        ),
        (QuickUnlockAnswer::Pressed, serde_json::json!({ "outcome": "pressed" })),
    ];
    for (answer, expected) in answers {
        let response = PromptResponse {
            id: "9".into(),
            decision: Decision::Approve,
            secret: None,
            retention: None,
            burst: false,
            quick_unlock: Some(answer.clone()),
            sign_session: false,
        };
        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["quick-unlock"], expected, "(answer {answer:?})");
        let line = serde_json::to_string(&response).unwrap();
        assert_eq!(serde_json::from_str::<PromptResponse>(&line).unwrap(), response);
    }
    let signed = QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) };
    assert!(
        !format!("{signed:?}").contains("c2lnbmVk"),
        "(debug of a signature): expected it redacted"
    );
}

#[test]
fn deny_response_is_two_fields() {
    let response = PromptResponse {
        id: "1".into(),
        decision: Decision::Deny,
        secret: None,
        retention: None,
        burst: false,
        quick_unlock: None,
        sign_session: false,
    };
    assert_eq!(serde_json::to_string(&response).unwrap(), r#"{"id":"1","decision":"deny"}"#);
}

#[test]
fn every_rejection_has_a_stable_wire_form_and_its_english_sentence() {
    let mut listed = 0;
    for (reason, name, english) in [
        (Rejection::WrongPassphrase, "wrong-passphrase", "Wrong passphrase. Try again."),
        (
            Rejection::WrongMasterPassword,
            "wrong-master-password",
            "Wrong master password. Try again.",
        ),
        (
            Rejection::WrongLoginSecret,
            "wrong-login-secret",
            "Wrong email or master password. Try again.",
        ),
        (Rejection::CodeNotAccepted, "code-not-accepted", "That code was not accepted. Try again."),
        (Rejection::TypeMasterPassword, "type-master-password", "Type the master password."),
        (Rejection::TypePassphrase, "type-passphrase", "Type the passphrase."),
        (Rejection::TypeCode, "type-code", "Type the code."),
        (Rejection::TypeNewPassword, "type-new-password", "Type the new password, twice."),
        (
            Rejection::EmptyNewPassword,
            "empty-new-password",
            "Type a password: the database needs one.",
        ),
        (Rejection::TypePin, "type-pin", "Type the PIN."),
        (Rejection::WrongPin, "wrong-pin", "Wrong PIN. Try again."),
        (Rejection::PinNotText, "pin-not-text", "The PIN is not text. Try again."),
        (Rejection::PinsDiffer, "pins-differ", "The PINs differ. Type the same PIN again."),
        (
            Rejection::QuickUnlockSpent,
            "quick-unlock-spent",
            "Windows Hello answered once already. Type the master password.",
        ),
        (
            Rejection::SecretOwedAfterQuickUnlock,
            "secret-owed-after-quick-unlock",
            "The vault is unlocked. This key also asks for the master password.",
        ),
        (Rejection::HelloCancelled, "hello-cancelled", "Windows Hello was cancelled."),
        (
            Rejection::HelloCancelledTryAgain,
            "hello-cancelled-try-again",
            "Windows Hello was cancelled. Try again.",
        ),
        (
            Rejection::QuickUnlockTurnedOff,
            "quick-unlock-turned-off",
            "Quick unlock turned off: it could not be used any more.",
        ),
        (Rejection::QuickUnlockOff, "quick-unlock-off", "Quick unlock is off."),
        (
            Rejection::VaultChangedDuringHello,
            "vault-changed-during-hello",
            "The vault changed while Windows Hello was open.",
        ),
        (Rejection::TouchIdCancelled, "touch-id-cancelled", "Touch ID was cancelled."),
        (
            Rejection::TouchIdTurnedOff,
            "touch-id-turned-off",
            "Quick unlock turned off: Touch ID no longer opens its key, as after a new \
             fingerprint. Turn it on again once unlocked.",
        ),
        (
            Rejection::VaultChangedDuringTouchId,
            "vault-changed-during-touch-id",
            "The vault changed while Touch ID was open.",
        ),
        (Rejection::TpmPinCancelled, "tpm-pin-cancelled", "The TPM PIN was not typed."),
        (
            Rejection::TpmPinTurnedOff,
            "tpm-pin-turned-off",
            "Quick unlock turned off: this TPM no longer opens its secret, as after it was cleared. Turn it on again once unlocked.",
        ),
        (
            Rejection::VaultChangedDuringTpmPin,
            "vault-changed-during-tpm-pin",
            "The vault changed while the PIN was asked.",
        ),
        (Rejection::PinTooShort, "pin-too-short", "A PIN needs at least 6 characters."),
        (Rejection::TpmPinWrong, "tpm-pin-wrong", "The TPM did not unlock: the PIN was wrong."),
        (
            Rejection::SingleSignOnRequired,
            "single-sign-on-required",
            "This account must use single sign-on. Close this dialog and run `chaveiro vault login --sso`, with your organization's identifier if the server needs one.",
        ),
    ] {
        let json = serde_json::json!({ "reason": name });
        assert_eq!(serde_json::to_value(reason).unwrap(), json, "(wire form of {reason:?})");
        assert_eq!(serde_json::from_value::<Rejection>(json).unwrap(), reason);
        assert_eq!(reason.english(), english, "(English sentence of {reason:?})");
        assert!(
            Rejection::KNOWN.contains(&reason),
            "(Rejection::KNOWN): expected {reason:?} listed"
        );
        listed += 1;
    }
    assert_eq!(
        listed,
        Rejection::KNOWN.len(),
        "(Rejection::KNOWN): expected exactly the reasons of the table"
    );
    assert_eq!(
        serde_json::from_value::<Rejection>(serde_json::json!({ "reason": "locked-out" })).unwrap(),
        Rejection::Other,
        "(unknown reason): expected the catch-all variant"
    );
}

/// #397: a prompter finds the reason of a message by its English words, since the reason
/// is not on its wire.
#[test]
fn a_message_is_the_english_of_the_one_reason_it_says() {
    for reason in Rejection::KNOWN {
        assert_eq!(
            Rejection::from_english(reason.english()),
            Some(reason),
            "(reason of {:?})",
            reason.english()
        );
    }
    for message in
        ["", "Wrong PIN. Tries left: 7.", "Wrong passphrase.", "wrong passphrase. try again."]
    {
        assert_eq!(
            Rejection::from_english(message),
            None,
            "(reason of {message:?}): expected none for words that are no reason's"
        );
    }
}

#[test]
fn a_rejection_reason_never_reaches_the_prompter() {
    let rejected = Verdict::Rejected {
        message: "Wrong passphrase. Try again.".into(),
        reason: Some(Rejection::WrongPassphrase),
    };
    assert_eq!(
        serde_json::to_string(&rejected).unwrap(),
        r#"{"verdict":"rejected","message":"Wrong passphrase. Try again."}"#,
        "(verdict line): expected the line a prompter reads, with no reason"
    );
    let read: Verdict =
        serde_json::from_str(r#"{"verdict":"rejected","message":"Wrong passphrase. Try again."}"#)
            .unwrap();
    assert_eq!(
        read,
        Verdict::Rejected { message: "Wrong passphrase. Try again.".into(), reason: None }
    );
}
