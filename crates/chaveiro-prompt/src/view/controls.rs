// SPDX-License-Identifier: GPL-3.0-or-later

//! The words of what the user acts on: the secret field, the retention choices and the
//! buttons.

use std::time::Duration;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::{tr, trn};
use chaveiro_prompt_proto::{Action, Ask, CodeSource, PromptRequest, QuickUnlockMode, Subject};

use super::{RetentionOption, program_name};

/// The text of the burst button: "Allow ssh for 30 s", or "Allow for 30 s" when the request
/// names no process. `None` when the request offers no burst. Whole sentences, not an
/// allowance glued to a verb: the order of the words differs between languages.
pub(super) fn burst_label(request: &PromptRequest) -> Option<String> {
    request.burst_seconds.map(|seconds| {
        let span = human_span(u64::from(seconds), "s");
        // A field is read by `chaveiro`, and what the allowance covers is what runs under
        // the program that started it.
        let allowed = request.process.as_ref().map(|process| {
            match (&request.action, process.ancestors.first()) {
                (Action::Reveal, Some(parent)) => parent,
                _ => &process.name,
            }
        });
        match allowed {
            Some(name) => {
                tr!("Allow {program} for {span}", program = program_name(name), span = span)
            }
            None => tr!("Allow for {span}", span = span),
        }
    })
}

/// The text of the signing session button, which says what is signed, for which program and
/// for how long. `None` when the request offers none, or is no file signature.
pub(super) fn session_label(request: &PromptRequest) -> Option<String> {
    let offer = request.sign_session.as_ref()?;
    let Action::SshSignature { namespace } = &request.action else { return None };
    // "1 hour" rather than "3600 s".
    let span = retention_label(&chaveiro_core::duration::format_duration(Duration::from_secs(
        u64::from(offer.seconds),
    )));
    let program = program_name(&offer.program);
    Some(if namespace == "git" {
        tr!("Let {program} sign Git commits for {span}", program = program, span = span)
    } else {
        let namespace = without_disguises(namespace);
        tr!(
            "Let {program} sign \u{201c}{namespace}\u{201d} files for {span}",
            program = program,
            namespace = namespace,
            span = span
        )
    })
}

/// The mode of the request's check when it answers an unlock: run in the dialog (Windows
/// Hello) or by the daemon (Touch ID). `None` without a check, and for the check of
/// turning quick unlock on.
pub(super) fn unlock_check_mode(request: &PromptRequest) -> Option<QuickUnlockMode> {
    request
        .quick_unlock
        .as_ref()
        .map(|check| check.mode)
        .filter(|mode| matches!(mode, QuickUnlockMode::Unlock | QuickUnlockMode::UnlockInDaemon))
}

/// The text of the same button while pressing it starts Windows Hello, or Touch ID.
pub(super) fn burst_hello_label(request: &PromptRequest) -> Option<String> {
    let touch_id = unlock_check_mode(request) == Some(QuickUnlockMode::UnlockInDaemon);
    request.burst_seconds.map(|seconds| {
        let span = human_span(u64::from(seconds), "s");
        match (&request.process, touch_id) {
            (Some(process), false) => tr!(
                "Windows Hello \u{b7} allow {program} for {span}",
                program = program_name(&process.name),
                span = span
            ),
            (None, false) => tr!("Windows Hello \u{b7} allow for {span}", span = span),
            (Some(process), true) => tr!(
                "Touch ID \u{b7} allow {program} for {span}",
                program = program_name(&process.name),
                span = span
            ),
            (None, true) => tr!("Touch ID \u{b7} allow for {span}", span = span),
        }
    })
}

/// True when the burst button, pressed with the password field empty, starts Windows
/// Hello or Touch ID: the use of a key whose vault is locked, with a quick unlock check.
pub(super) fn burst_starts_hello(request: &PromptRequest) -> bool {
    !matches!(request.action, Action::Unlock) && unlock_check_mode(request).is_some()
}

/// The word on the button that refuses. Unlocking, logging in, editing a policy and
/// loading the configuration are things the user set out to do, so there is nobody to
/// deny.
pub(super) fn decline_label(action: &Action) -> &'static str {
    match action {
        Action::Unlock
        | Action::Login
        | Action::ChangePolicy { .. }
        | Action::ReloadConfiguration { .. }
        | Action::EnableQuickUnlock { .. }
        | Action::ApproveVaultSources { .. }
        | Action::CreateDatabase { .. }
        | Action::CreateTpmKey { .. }
        | Action::UnlockWithPin
        | Action::ChooseQuickUnlockPin { .. }
        | Action::DeleteTpmKey { .. }
        | Action::CreateEnclaveKey { .. }
        | Action::DeleteEnclaveKey
        | Action::ChangeMasterKey { .. }
        | Action::ChangeDatabaseSettings { .. } => tr!("Cancel"),
        _ => tr!("Deny"),
    }
}

/// The PIN dialog says how many tries are left once there are this many or fewer.
const PIN_TRIES_WORTH_SHOWING: u8 = 3;

pub(super) fn secret_label(request: &PromptRequest) -> Option<String> {
    match request.ask {
        Ask::Confirm => None,
        Ask::Passphrase => Some(match (&request.subject, &request.action) {
            (Subject::SshKey { name, .. }, _)
            | (
                Subject::Configuration { .. },
                Action::ReloadConfiguration { passphrase_of: Some(name), .. },
            ) => tr!("Passphrase for {name}", name = name),
            (_, Action::OpenImport) => tr!("Password of the export file").to_owned(),
            _ => tr!("Passphrase").to_owned(),
        }),
        Ask::NewPassword if request.action == Action::ExportPassword => {
            Some(tr!("Password for the export file").to_owned())
        }
        Ask::NewPassword => Some(tr!("New master password").to_owned()),
        Ask::Pin => Some(match (&request.subject, request.pin_tries_left) {
            // The last tries are the ones to be careful with: a typo on the last one blocks
            // the key until it is reset.
            (Subject::SshKey { name, .. }, Some(left)) if left <= PIN_TRIES_WORTH_SHOWING => {
                trn!(
                    "PIN for {name} ({count} try left)",
                    "PIN for {name} ({count} tries left)",
                    u64::from(left),
                    name = name,
                    count = left
                )
            }
            // A key being made has no tries to count: the PIN is a new one.
            (Subject::SshKey { name, .. }, _)
                if matches!(request.action, Action::CreateTpmKey { confirming_pin: true, .. }) =>
            {
                tr!("New PIN for {name}, again", name = name)
            }
            (Subject::SshKey { name, .. }, _)
                if matches!(request.action, Action::CreateTpmKey { .. }) =>
            {
                tr!("New PIN for {name}", name = name)
            }
            (Subject::SshKey { name, .. }, _) => tr!("PIN for {name}", name = name),
            _ => match request.action {
                Action::UnlockWithPin => tr!("TPM PIN").to_owned(),
                Action::ChooseQuickUnlockPin { confirming: false } => tr!("New TPM PIN").to_owned(),
                Action::ChooseQuickUnlockPin { confirming: true } => {
                    tr!("New TPM PIN, again").to_owned()
                }
                _ => tr!("PIN").to_owned(),
            },
        }),
        Ask::MasterPassword => Some(match &request.subject {
            Subject::Vault { account, .. } => {
                tr!("Master password for {account}", account = account)
            }
            // The password of the database as it is, as for a key change, unless the dialog
            // is about its contents.
            Subject::Database { .. }
                if matches!(
                    request.action,
                    Action::EmptyTrash { .. }
                        | Action::ChangeDatabaseSettings { .. }
                        | Action::ImportItems { .. }
                        | Action::ExportItems { .. }
                ) =>
            {
                tr!("Master password").to_owned()
            }
            Subject::Database { .. } => tr!("Current master password").to_owned(),
            Subject::SshKey { .. }
            | Subject::VaultField { .. }
            | Subject::VaultItem { .. }
            | Subject::OrganizationItem { .. }
            | Subject::NewOrganizationItem { .. }
            | Subject::VaultFolder { .. }
            | Subject::Program { .. }
            | Subject::Configuration { .. } => tr!("Master password").to_owned(),
        }),
        Ask::Code => Some(match &request.code_source {
            Some(CodeSource::Authenticator) => tr!("Code from your authenticator app").to_owned(),
            Some(CodeSource::Email { address: Some(address) }) => {
                tr!("Code sent to {address}", address = address)
            }
            Some(CodeSource::Email { address: None }) => tr!("Code sent to your email").to_owned(),
            Some(CodeSource::NewDevice) => tr!("Code from the email about a new device").to_owned(),
            Some(CodeSource::YubiKey) => tr!("Touch your YubiKey to type its code").to_owned(),
            // Asked with a button, never with a field.
            Some(CodeSource::SecurityKey { .. }) | None => tr!("Code").to_owned(),
        }),
    }
}

pub(super) fn retention_options(request: &PromptRequest) -> (Vec<RetentionOption>, usize) {
    let Some(offered) = &request.retention else {
        return (Vec::new(), 0);
    };
    let options: Vec<RetentionOption> = offered
        .choices
        .iter()
        .map(|value| RetentionOption { value: value.clone(), label: retention_label(value) })
        .collect();
    let default = offered.choices.iter().position(|value| *value == offered.default).unwrap_or(0);
    (options, default)
}

/// What the user reads for a retention value: `never`, `session` or a duration such as
/// `15m`. A value of another shape is shown as it is.
#[must_use]
pub fn retention_label(value: &str) -> String {
    match value {
        "never" => return tr!("Just once").to_owned(),
        "session" => return tr!("Until locked").to_owned(),
        _ => {}
    }
    let digits = value.trim_end_matches(|unit: char| unit.is_ascii_alphabetic());
    let unit = value.get(digits.len()..).unwrap_or_default();
    match digits.parse::<u64>() {
        Ok(amount) if matches!(unit, "s" | "m" | "h" | "d") => human_span(amount, unit),
        _ => value.to_owned(),
    }
}

/// `amount` of `unit` (`s`, `m`, `h` or `d`) as short text: `30 s`, `15 min`, `1 hour`.
fn human_span(amount: u64, unit: &str) -> String {
    match unit {
        "s" => tr!("{amount} s", amount = amount),
        "m" => tr!("{amount} min", amount = amount),
        "h" => trn!("{amount} hour", "{amount} hours", amount, amount = amount),
        _ => trn!("{amount} day", "{amount} days", amount, amount = amount),
    }
}

/// Text of the button that refuses, `remaining_seconds` before the dialog closes by
/// itself: `word` (see [`PromptView::decline_label`](super::PromptView::decline_label)) and, near
/// the end, the countdown. It shows only then, so the dialog stays still for as long as it can.
#[must_use]
pub fn deny_label(word: &str, remaining_seconds: u64) -> String {
    if remaining_seconds <= COUNTDOWN_SECONDS {
        tr!("{word} \u{b7} {seconds} s", word = word, seconds = remaining_seconds)
    } else {
        word.to_owned()
    }
}

/// How long before the end the deny button starts counting down.
pub const COUNTDOWN_SECONDS: u64 = 15;

/// How long until the text of the button that refuses next changes, with `left` before the
/// dialog closes by itself: until [`COUNTDOWN_SECONDS`] are left, then until the count drops a
/// second. The count is `left` in seconds rounded up (what the window passes to
/// [`deny_label`]), so it drops when `left` falls to the whole second below it, and its last
/// step ends at the deadline.
///
/// The dialog wakes at these moments and at no others, so an hour-long dialog sits idle
/// until its last quarter minute.
#[must_use]
pub fn label_changes_in(left: Duration) -> Duration {
    let seconds = left.as_millis().div_ceil(1000);
    if seconds > u128::from(COUNTDOWN_SECONDS) {
        left.saturating_sub(Duration::from_secs(COUNTDOWN_SECONDS))
    } else {
        let next = u64::try_from(seconds.saturating_sub(1)).unwrap_or(0);
        left.saturating_sub(Duration::from_secs(next))
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod sign_session_tests {
    use chaveiro_prompt_proto::{KeySource, Origin, SignSessionOffer};

    use super::*;

    #[test]
    fn the_session_button_names_what_is_signed_by_whom_and_for_how_long() {
        let request = |namespace: &str| PromptRequest {
            version: chaveiro_prompt_proto::PROTOCOL_VERSION,
            id: "1".into(),
            ask: Ask::Confirm,
            subject: Subject::SshKey {
                name: "git".into(),
                fingerprint: "SHA256:x".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshSignature { namespace: namespace.into() },
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            sign_session: Some(SignSessionOffer { seconds: 3600, program: "bash".into() }),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 1000,
        };
        let git = session_label(&request("git")).unwrap_or_default();
        assert!(git.contains("bash") && git.contains("Git") && git.contains('1'), "{git:?}");
        let other = session_label(&request("file")).unwrap_or_default();
        assert!(other.contains("file"), "received: {other:?}");
        let mut none = request("git");
        none.sign_session = None;
        assert_eq!(session_label(&none), None);
    }
}
