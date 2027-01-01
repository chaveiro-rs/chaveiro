// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's wording for what the daemon reports: times, key states, policies, and
//! the refusals a person can act on.

use chaveiro_core::audit::WritePurpose;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_i18n::tr;
use chaveiro_proto::{
    AuditAction, AuditEvent, AuditOutcome, CERTIFICATE_EXPIRY_WARNING_SECONDS, ControlError,
    ErrorCode, SignSessionStatus, SshKey, SshKeyCertificateState, SshKeySource, SshKeyState,
    VaultItemType, VaultQuickUnlock, local_time_words, sso_login_command, utc_time_words,
};

use crate::daemon::DaemonError;
pub use crate::duration::human_duration;
use crate::fields::fields_of;
use crate::policy_terms::{origin_rule_words, relock_event_words};
use crate::view::Tone;

/// How fresh the copy of the vault is: "synced just now", "synced 5m ago".
#[must_use]
pub fn synced_words(seconds_ago: u64) -> String {
    if seconds_ago < 60 {
        tr!("synced just now").to_owned()
    } else {
        tr!("synced {age} ago", age = human_duration(seconds_ago))
    }
}

/// A key's state: "Locked", "Unlocked · 7h 59m left", "Unlocked".
#[must_use]
pub fn key_state_words(key: &SshKey) -> String {
    match key.state {
        // Nothing locks a key file without a passphrase: the agent just has not read it.
        SshKeyState::Locked if key.passphrase == Some(false) => tr!("No passphrase").to_owned(),
        SshKeyState::Locked => tr!("Locked").to_owned(),
        SshKeyState::Unlocked { remaining_seconds: Some(seconds) } => {
            tr!("Unlocked · {left} left", left = human_duration(seconds))
        }
        SshKeyState::Unlocked { remaining_seconds: None } => tr!("Unlocked").to_owned(),
        SshKeyState::OnDevice => tr!("Signs on its device").to_owned(),
        SshKeyState::Other => tr!("Unknown state").to_owned(),
    }
}

/// What every use of a key requires, in words.
#[must_use]
pub fn gate_words(gate: &str) -> String {
    match gate {
        "none" => tr!("No approval").to_owned(),
        "confirm" => tr!("One click per use").to_owned(),
        "passphrase" => tr!("Passphrase every use").to_owned(),
        "master" => tr!("Master password every use").to_owned(),
        other => other.to_owned(),
    }
}

/// How long a key stays unlocked once its secret is typed, in words.
#[must_use]
pub fn retention_words(retain: &str) -> String {
    match retain {
        "never" => tr!("never kept unlocked").to_owned(),
        "session" => tr!("kept unlocked until logout").to_owned(),
        duration => tr!("kept unlocked {duration}", duration = duration),
    }
}

/// The line under a key's name: its algorithm and where it lives.
#[must_use]
pub fn key_origin_words(key: &SshKey) -> String {
    match key.source {
        SshKeySource::File => tr!("{algorithm} · key file", algorithm = key.algorithm),
        SshKeySource::Vault => tr!("{algorithm} · vault", algorithm = key.algorithm),
        SshKeySource::SecurityKey => tr!("{algorithm} · security key", algorithm = key.algorithm),
        SshKeySource::Tpm => tr!("{algorithm} · TPM", algorithm = key.algorithm),
        SshKeySource::SecureEnclave => {
            tr!("{algorithm} · Secure Enclave", algorithm = key.algorithm)
        }
        SshKeySource::Other => key.algorithm.clone(),
    }
}

/// The policy of a key: "One click per use · kept unlocked 8h", with the longest signing
/// session the key offers, and a line for each of `sessions` that is this key's: what may
/// sign without asking is said where the key is read.
#[must_use]
pub fn policy_words(key: &SshKey, sessions: &[SignSessionStatus]) -> String {
    let mut words = standing_policy_words(key);
    if key.policy.sign_session != "off" {
        words = tr!(
            "{policy} · signing sessions up to {duration}",
            policy = words,
            duration = key.policy.sign_session
        );
    }
    for session in sessions.iter().filter(|session| session.key == key.name) {
        words.push('\n');
        words.push_str(&tr!(
            "{program} signs without asking for {time} more",
            program = session.program,
            time = human_duration(session.remaining_seconds)
        ));
    }
    words
}

/// The policy without its signing sessions. A security key or a TPM key is never unlocked or
/// locked, so this is its approval alone.
fn standing_policy_words(key: &SshKey) -> String {
    if key.source.is_device() {
        return gate_words(&key.policy.gate);
    }
    let words =
        format!("{} · {}", gate_words(&key.policy.gate), retention_words(&key.policy.retain));
    if key.policy.relock_on.is_empty() {
        words
    } else {
        let events = key.policy.relock_on.iter().map(|event| relock_event_words(event));
        tr!(
            "{policy} · locks on {events}",
            policy = words,
            events = events.collect::<Vec<_>>().join(", ")
        )
    }
}

/// Where requests for a key may come from: "this computer, forwarded from *.example.com".
#[must_use]
pub fn origins_words(key: &SshKey) -> String {
    if key.policy.origins.is_empty() {
        tr!("nowhere").to_owned()
    } else {
        let origins = key.policy.origins.iter().map(|rule| origin_rule_words(rule));
        origins.collect::<Vec<_>>().join(", ")
    }
}

/// The most characters of a certificate's principals a key card shows.
const MAX_PRINCIPAL_CHARACTERS: usize = 48;

/// The line a key card shows for its certificate, and how loud it is, at `now` (Unix
/// time). `None` for a key without one: the card then has no such line.
///
/// A certificate that ends within a day, has ended, has not begun or cannot be used reads
/// as a caution; one in good standing as plain text. The times are spans from now, so no
/// time zone is involved. The principals come filtered by the daemon and are shortened
/// here.
#[must_use]
pub fn certificate_words(key: &SshKey, now: u64) -> Option<(String, Tone)> {
    let certificate = key.certificate.as_ref()?;
    let Some(details) = &certificate.details else {
        // The agent's own problem text stays as it sent it.
        let why = certificate.problem.as_deref().unwrap_or_else(|| tr!("it cannot be read"));
        return Some((tr!("Certificate not offered: {why}", why = why), Tone::Caution));
    };
    let who = if details.principals.is_empty() {
        tr!("any user").to_owned()
    } else {
        elide(&details.principals.join(", "), MAX_PRINCIPAL_CHARACTERS)
    };
    let (when, tone) = match (certificate.state, details.valid_before) {
        (SshKeyCertificateState::Offered, None) => (tr!("no expiry").to_owned(), Tone::Neutral),
        (SshKeyCertificateState::Offered, Some(end)) => {
            let left = end.saturating_sub(now);
            let tone = if certificate.ends_within(now, CERTIFICATE_EXPIRY_WARNING_SECONDS) {
                Tone::Caution
            } else {
                Tone::Neutral
            };
            (tr!("expires in {left}", left = human_duration(left)), tone)
        }
        (SshKeyCertificateState::Expired, end) => {
            let ago = end.map_or(0, |end| now.saturating_sub(end));
            (tr!("expired {ago} ago, not offered", ago = human_duration(ago)), Tone::Caution)
        }
        (SshKeyCertificateState::NotYetValid, _) => (
            tr!(
                "valid in {wait}, not offered yet",
                wait = human_duration(details.valid_after.saturating_sub(now))
            ),
            Tone::Caution,
        ),
        // A state a newer agent reports: the agent's own problem text is all there is.
        _ => (
            certificate.problem.clone().unwrap_or_else(|| tr!("not offered").to_owned()),
            Tone::Caution,
        ),
    };
    Some((tr!("Certificate · {who} · {when}", who = who, when = when), tone))
}

/// `text` cut to at most `max` characters, ending in an ellipsis when it was cut.
fn elide(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max.saturating_sub(1)).collect();
    format!("{}…", kept.trim_end())
}

/// What the quick unlock toggle does, or why it does nothing, for its hover hint: `held`
/// as the agent reports it, with the vault `unlocked` or not.
#[must_use]
pub fn quick_unlock_words(held: &VaultQuickUnlock, unlocked: bool) -> String {
    let unavailable = held.unavailable.as_deref().map(plain_reason);
    // Windows Hello or Touch ID: what the agent of this system opens the vault with.
    let mechanism = Mechanism::of_this_system().name();
    if !held.enabled {
        return match (unavailable, unlocked) {
            (Some(reason), _) => {
                tr!("Quick unlock cannot be turned on here: {reason}.", reason = reason)
            }
            (None, false) => tr!("Unlock the vault to turn quick unlock on.").to_owned(),
            (None, true) => tr!(
                "A click turns quick unlock on: the vault then unlocks with {mechanism}. The \
                 agent's dialog asks for the master password.",
                mechanism = mechanism
            ),
        };
    }
    if let Some(reason) = unavailable {
        return tr!(
            "{mechanism} cannot run here: {reason}. A click turns quick unlock off.",
            mechanism = mechanism,
            reason = reason
        );
    }
    if let Some(reason) = held.unusable.as_deref().map(plain_reason) {
        return tr!(
            "{mechanism} will not unlock the vault: {reason}. The next unlock takes the master \
             password. A click turns quick unlock off.",
            mechanism = mechanism,
            reason = reason
        );
    }
    if held.needs_password_first {
        return tr!(
            "The agent restarted: the master password unlocks the vault once, then {mechanism} \
             does. A click turns quick unlock off.",
            mechanism = mechanism
        );
    }
    let mut words = match held.expires_in_seconds {
        Some(seconds) => tr!(
            "The vault unlocks with {mechanism} until quick unlock turns off in {left}. A click \
             turns quick unlock off.",
            mechanism = mechanism,
            left = human_duration(seconds)
        ),
        None => tr!(
            "The vault unlocks with {mechanism}. A click turns quick unlock off.",
            mechanism = mechanism
        ),
    };
    // The key keeps the access control it was made with: a setting changed since, whose new
    // key was not made, is said, most of all when the key is the looser one.
    let mismatch = match held.key_login_password {
        Some(true) if !held.login_password => Some(tr!(
            "The key in use still opens with the Mac's login password, though the setting is \
             off. Turn quick unlock off and on again to make a new key."
        )),
        Some(false) if held.login_password => Some(tr!(
            "The setting asks for the Mac's login password, but the key in use opens with \
             fingerprints only. Turn quick unlock off and on again to make a new key."
        )),
        _ => None,
    };
    if let Some(note) = mismatch {
        words.push(' ');
        words.push_str(note);
    }
    words
}

/// A reason the agent gives, without the house form's `(subject): expected … | received: `
/// before it and without a closing full stop, to sit inside a sentence.
fn plain_reason(reason: &str) -> &str {
    let received = reason.rsplit_once("| received: ").map_or(reason, |(_, received)| received);
    received.trim().trim_end_matches('.')
}

/// Whether a record is quick unlock turned on (`Some(true)`) or off (`Some(false)`); `None`
/// for any other record.
#[must_use]
pub fn quick_unlock_turned(event: &AuditEvent) -> Option<bool> {
    if event.action != AuditAction::Policy {
        return None;
    }
    match event.purpose.as_deref() {
        Some("quick-unlock on") => Some(true),
        Some("quick-unlock off") => Some(false),
        _ => None,
    }
}

/// What a refused vault action means for the person who asked, with the daemon's own
/// words when there is nothing better to say.
///
/// `doing` is the action as a verb phrase in the language in use (`unlock work`, in
/// Portuguese `desbloquear work`), the part of the sentence after "could not". The agent's
/// own `message` stays as it sent it, in English.
#[must_use]
pub fn refusal_words(doing: &str, error: &DaemonError) -> String {
    refusal_words_in(None, doing, error)
}

/// [`refusal_words`] for a request about `vault`, which the command to run then names:
/// without the name it is for the default vault. `None` when the request named none.
#[must_use]
pub fn refusal_words_in(vault: Option<&str>, doing: &str, error: &DaemonError) -> String {
    let in_vault = |command: &str| match vault {
        Some(name) => format!("{command} --vault {name}"),
        None => command.to_owned(),
    };
    match error {
        DaemonError::NotRunning { .. } => {
            tr!("Could not {doing}: the agent is not running.", doing = doing)
        }
        DaemonError::Refused(ControlError { code: ErrorCode::NotApproved, message, reason }) => {
            tr!(
                "Did not {doing}: {why}.",
                doing = doing,
                why = not_approved_words(reason.as_deref(), message)
            )
        }
        DaemonError::Refused(ControlError { code: ErrorCode::KdfChanged, message, .. }) => tr!(
            "{message}\nNothing was sent to the server. If your account uses these settings because \
             you set them in the web vault, run `{command}`.",
            message = message,
            command = in_vault("chaveiro vault login --accept-kdf-change")
        ),
        DaemonError::Refused(ControlError { code: ErrorCode::UnknownRequest, .. }) => tr!(
            "Could not {doing}: the agent is older than this window. Restart it: `chaveiro stop`, then start `chaveiro-agent`.",
            doing = doing
        ),
        DaemonError::Refused(ControlError { message, reason, .. })
            if sso_login_command(reason.as_deref()).is_some() =>
        {
            tr!(
                "Could not {doing}: {message}\nThis account signs in with single sign-on, which \
                 this window has no button for. Run `{command}` in a terminal.",
                doing = doing,
                message = message,
                command = in_vault(&sso_login_command(reason.as_deref()).unwrap_or_default())
            )
        }
        DaemonError::Refused(ControlError { message, .. })
        | DaemonError::NoAnswer(message)
        | DaemonError::Failed(message)
        | DaemonError::NotSent(message) => {
            tr!("Could not {doing}: {message}", doing = doing, message = message)
        }
    }
}

/// Why an approval did not come, from the refusal's reason. A daemon older than reasons
/// sends none, and its message is read instead.
fn not_approved_words(reason: Option<&str>, message: &str) -> &'static str {
    match reason {
        Some("timeout") => tr!("the dialog timed out"),
        Some("too-many-attempts") => tr!("the password was wrong too many times"),
        Some("no-prompter") => tr!("the agent could not show its dialog"),
        Some("cancelled") => tr!("the request was cancelled"),
        Some("not-asked") => tr!("it needs an approval in the agent's dialog"),
        Some("recently-denied") => {
            tr!("the same request was refused a moment ago; try again shortly")
        }
        Some(_) => tr!("the dialog was closed without approving"),
        None if message.contains("timed out") || message.contains("no answer in time") => {
            tr!("the dialog timed out")
        }
        None if message.contains("too many") => tr!("the password was wrong too many times"),
        None if message.contains("no way to ask") => tr!("the agent could not show its dialog"),
        None => tr!("the dialog was closed without approving"),
    }
}

/// How long ago a record happened, for a list: `just now`, `5m ago`, `3h ago`, `2d ago`.
/// `None` once it is more than two weeks old: the list shows the date instead.
#[must_use]
pub fn ago_words(seconds_ago: u64) -> Option<String> {
    const TWO_WEEKS: u64 = 14 * 86_400;
    match seconds_ago {
        0..60 => Some(tr!("just now").to_owned()),
        60..3600 => Some(tr!("{minutes}m ago", minutes = seconds_ago / 60)),
        3600..86_400 => Some(tr!("{hours}h ago", hours = seconds_ago / 3600)),
        86_400..TWO_WEEKS => Some(tr!("{days}d ago", days = seconds_ago / 86_400)),
        _ => None,
    }
}

/// An exact time for a detail, in local time with its offset from UTC:
/// `2026-12-07 14:09:14 UTC-03:00`. `utc_offset` is the offset at that instant, so a summer
/// record keeps its summer time. Without one it is the UTC time.
#[must_use]
pub fn absolute_words(unix_seconds: u64, utc_offset: Option<i32>) -> String {
    match utc_offset {
        Some(offset) => local_time_words(unix_seconds, offset),
        None => utc_time_words(unix_seconds),
    }
}

/// The date of [`absolute_words`]: `2026-12-07`.
#[must_use]
pub fn date_words(unix_seconds: u64, utc_offset: Option<i32>) -> String {
    absolute_words(unix_seconds, utc_offset).chars().take(10).collect()
}

/// A field of a vault item as the detail pane labels it: `One-time code` for `totp`. A
/// name the window does not know is shown as written.
#[must_use]
pub fn field_words(name: &str) -> String {
    const TYPES: [VaultItemType; 8] = [
        VaultItemType::Login,
        VaultItemType::Card,
        VaultItemType::Identity,
        VaultItemType::BankAccount,
        VaultItemType::DriversLicense,
        VaultItemType::Passport,
        VaultItemType::SshKey,
        VaultItemType::SecureNote,
    ];
    TYPES
        .into_iter()
        .flat_map(|item_type| fields_of(item_type).iter())
        .find(|spec| spec.name == name)
        .map_or_else(|| name.to_owned(), |spec| spec.label().to_owned())
}

/// Where a request came from, in words: `Local`, `WSL Ubuntu-24.04`, `Forwarded from
/// bastion.example.com`, `Container docker-3f2a9c1d4e5b`. An origin the window does not know
/// is shown as written.
#[must_use]
pub fn origin_words(origin: &str) -> String {
    match origin {
        "local" => tr!("Local").to_owned(),
        "wsl" => tr!("WSL").to_owned(),
        "container" => tr!("Container").to_owned(),
        "container:unreadable" => tr!("Container, namespaces unreadable").to_owned(),
        "unknown" => tr!("Unknown origin").to_owned(),
        other => match (
            other.strip_prefix("wsl:"),
            other.strip_prefix("forwarded:"),
            other.strip_prefix("container:"),
        ) {
            (Some(distribution), _, _) if !distribution.is_empty() => {
                tr!("WSL {distribution}", distribution = distribution)
            }
            (_, Some(host), _) if !host.is_empty() => {
                tr!("Forwarded from {host}", host = host)
            }
            (_, _, Some(detail)) if !detail.is_empty() => {
                tr!("Container {detail}", detail = detail)
            }
            _ => other.to_owned(),
        },
    }
}

/// How a use was approved, in words. An approval the window does not know is shown as
/// written.
#[must_use]
pub fn approval_words(approval: &str) -> String {
    match approval {
        "none" => tr!("No approval needed"),
        "confirm" => tr!("Approved in the dialog"),
        "passphrase" => tr!("Passphrase typed in the dialog"),
        "master-password" => tr!("Master password typed in the dialog"),
        "master-password+code" => tr!("Master password and login code typed"),
        "burst" => tr!("Covered by an earlier approval"),
        "window" => tr!("Approved by a click in this window"),
        // Windows Hello or Touch ID, whichever this system's quick unlock is.
        "quick-unlock" => {
            return tr!(
                "Confirmed with {mechanism}",
                mechanism = Mechanism::of_this_system().name()
            );
        }
        other => other,
    }
    .to_owned()
}

/// The reason of a record, in words, or none when it has no reason. A reason means what the
/// action makes of it: `user` is a lock or a logout you asked for.
#[must_use]
pub fn event_reason_words(event: &AuditEvent) -> Option<String> {
    let words = match (event.action, event.reason.as_deref()?) {
        (AuditAction::Logout, "user") => tr!("You logged out").to_owned(),
        // Only a quick unlock fails with it.
        (AuditAction::Unlock, "expired") => {
            tr!("The master password was typed too long ago for quick unlock").to_owned()
        }
        (_, reason) => reason_words(reason),
    };
    Some(words)
}

/// Why a request was refused or did not go through, in words. A reason the window does not
/// know is shown as written. Several are the ones `chaveiro log` prints raw.
fn reason_words(reason: &str) -> String {
    match reason {
        "origin-not-allowed" => tr!("The key does not allow requests from there"),
        "user-denied" => tr!("You said no in the dialog"),
        "recently-denied" => tr!("You said no to the same request a moment before"),
        "timeout" => tr!("No answer in time"),
        "cancelled" => tr!("Cancelled"),
        "too-many-attempts" => tr!("Wrong secret too many times"),
        "wrong-secret" => tr!("Wrong secret"),
        "secret-required" => tr!("A secret was needed"),
        "no-prompter" => tr!("No dialog could open"),
        "prompter-protocol" | "prompter-failed" => tr!("The dialog failed"),
        "sha1-refused" => tr!("SHA-1 signatures are refused"),
        "unknown-key" => tr!("No such key"),
        "unsupported-key-type" => tr!("The key type is not supported"),
        "corrupt-key" => tr!("The key file is damaged"),
        "key-changed" => tr!("The key changed on disk"),
        "key-unavailable" => tr!("The key was not available"),
        "sign-failed" => tr!("Signing failed"),
        "device-missing" => tr!("The device that holds the key was not found"),
        "device-refused" => tr!("The device was not touched, or its prompt was cancelled"),
        "device-timeout" => tr!("The device was not touched in time"),
        "device-failed" => tr!("The device could not sign"),
        "not-ssh-data" => tr!("A key made for a web site signs only SSH logins and signatures"),
        "on-device" => tr!("The key signs on its device and has nothing to unlock"),
        "agent-is-read-only" => tr!("The agent does not add or remove keys"),
        "ssh-private-key" => tr!("A private key is not released this way"),
        "unknown-item" => tr!("No such item"),
        "ambiguous-item" => tr!("More than one item has that name"),
        "unreadable-item" => tr!("The item has no id of its own in the database"),
        "unknown-field" => tr!("No such field"),
        "field-absent" => tr!("The item has no value there"),
        "not-asked" => tr!("Needs an approval in the agent's dialog"),
        "vault-key" => tr!("The key lives in the vault"),
        "unprotected" => tr!("The key has no passphrase"),
        "retains-nothing" => tr!("The key's policy keeps nothing unlocked"),
        "gui-only" => tr!("The key's policy allows only the dialog"),
        "screen-lock" => tr!("Screen locked"),
        "suspend" => tr!("Computer suspended"),
        "idle" => tr!("Unused for a while"),
        "logout" => tr!("Logged out of the session"),
        "user" => tr!("Locked by you"),
        "expired" => tr!("Its time to stay unlocked ran out"),
        "agent-stopped" => tr!("The agent stopped"),
        "helper-changed" => tr!("The program changed since the agent started"),
        "helper-traced" => tr!("Another program is attached to it"),
        "helper-unchecked" => tr!("The agent could not tell whether a program is attached to it"),
        "config-changed" => tr!("The configuration changed on disk meanwhile"),
        "beyond-item" => tr!("The vault item allows less than that"),
        "invalid-policy" => tr!("The policy is not one the configuration accepts"),
        "config-unreadable" => tr!("The configuration could not be read"),
        "config-unwritable" => tr!("The configuration could not be written"),
        "sources-unapproved" => {
            tr!("A vault's source was not approved, and a click cannot approve it")
        }
        "terminal-needs-secret" => {
            tr!("A terminal could not approve it: the key has no secret to type")
        }
        "certificate-expired" => tr!("The SSH certificate has expired"),
        "certificate-not-yet-valid" => tr!("The SSH certificate is not valid yet"),
        "gate-tightened" => tr!("The key's policy asks for the master password now"),
        "host-key-mismatch" => tr!("The login names another server than the connection"),
        "key-mismatch" => tr!("The request names one key and its data another"),
        "session-mismatch" => tr!("The login is for another session than the connection"),
        "enclave-failed" => tr!("The Secure Enclave failed"),
        "enclave-key-refused" => tr!("The Secure Enclave's key could not be used"),
        "enclave-refused" => tr!("The system's prompt was cancelled or did not accept you"),
        "no-enclave" => tr!("This computer has no usable Secure Enclave"),
        "no-tpm" => tr!("This computer has no usable TPM 2.0"),
        "tpm-failed" => tr!("The TPM failed"),
        "tpm-key-changed" => tr!("The TPM's key changed while you were asked"),
        "tpm-key-exists" => tr!("The TPM already has a key of that name"),
        "tpm-key-missing" => tr!("The TPM does not have the key"),
        "tpm-key-refused" => tr!("The TPM's key could not be used"),
        "api-key-refused" => tr!("The server did not accept the API key"),
        "browser-unavailable" => tr!("The browser could not be opened"),
        "invalidated" => tr!("Quick unlock has to be turned on again"),
        "keyring-unavailable" => tr!("The system's keyring could not be used"),
        "locked" | "vault-locked" => tr!("The vault was locked"),
        "logged-out" => tr!("The vault is logged out"),
        "login-required" => tr!("The server asks for a new login"),
        "no-vault" => tr!("No such vault"),
        "read-only-vault" => tr!("The vault can only be read"),
        "second-factor-unsupported" => {
            tr!("The server wants a second step this login does not support")
        }
        "sso-not-completed" => tr!("The sign-in in the browser did not finish"),
        "sso-refused" => tr!("The server refused the sign-in"),
        "superseded" => tr!("The vault changed while the prompt was open"),
        "unapproved-source" => tr!("No configuration you approved names the vault's source"),
        "ambiguous-attachment" => tr!("More than one attachment has that name"),
        "ambiguous-field" => tr!("More than one field has that name"),
        "ambiguous-login" => tr!("More than one login matches the address"),
        "no-login" => tr!("No login matches the address"),
        "password-hidden" => tr!("The organization hides the password from you"),
        "unknown-attachment" => tr!("No such attachment"),
        "unknown-version" => tr!("No such version in the history"),
        "unsupported-source" => tr!("A KeePass database keeps no list of earlier passwords"),
        "bad-proof" => tr!("The browser did not prove its key"),
        "browser-name-taken" => tr!("Another paired browser has that name"),
        "browser-not-paired" => tr!("The browser is not paired with the vault"),
        "browser-pairings-changed" => tr!("The list of paired browsers was changed"),
        "browser-pairings-unusable" => tr!("The list of paired browsers could not be read"),
        "browser-pairings-unwritten" => tr!("The list of paired browsers could not be written"),
        "no-challenge" => tr!("The browser skipped the start of the connection"),
        "no-master-password" => tr!("The vault has no master password"),
        "not-a-web-page" => tr!("The page is not a web page"),
        "too-many-browsers" => tr!("Too many browsers are paired"),
        "ambiguous-collection" => tr!("More than one collection has that name"),
        "ambiguous-folder" => tr!("More than one folder has that name"),
        "ambiguous-organization" => tr!("More than one organization has that name"),
        "conflict" => tr!("It changed meanwhile, so nothing was written"),
        "duplicate-key" => tr!("The key is there already"),
        "folder-not-found" => tr!("No such folder"),
        "folder-not-trashed" => tr!("The folder is not in the recycle bin"),
        "folder-trashed" => tr!("The folder is in the recycle bin"),
        "invalid-collection" => tr!("No such collection"),
        "invalid-folder" => tr!("The folder cannot be used for this"),
        "invalid-folder-name" => tr!("A folder cannot have that name"),
        "invalid-item" => tr!("The item cannot be saved like that"),
        "invalid-key" => tr!("The SSH key could not be read"),
        "invalid-organization" => tr!("No such organization"),
        "invalid-setting" => tr!("The setting has a value it cannot have"),
        "io" => tr!("The file could not be written"),
        "item-missing" => tr!("The item is no longer there"),
        "name-taken" => tr!("The name is in use"),
        "named-by-entry" => tr!("The configuration names the SSH key"),
        "no-history" => tr!("The item has no earlier versions"),
        "not-a-keepass-database" => tr!("Only a KeePass database can do this"),
        "not-a-login" => tr!("The item is not a login"),
        "not-a-server-account" => tr!("Only an account on a server can do this"),
        "nothing-to-change" => tr!("There was nothing to change"),
        "nothing-to-empty" => tr!("There was nothing to delete"),
        "outcome-unknown" => tr!("The server did not say whether it was saved"),
        "read-only-collection" => tr!("You may not add items to the collection"),
        "unsupported-algorithm" => tr!("The agent does not make keys of that type"),
        "wrong-passphrase" => tr!("The passphrase of the key file is wrong or missing"),
        "wrong-type" => tr!("The item is of another kind"),
        "changed-while-asked" => tr!("Something changed while you were asked"),
        "invalid-pick" => tr!("The choices do not fit the two items"),
        "move-in-progress" => tr!("Another move of the item is running"),
        "not-carried" => tr!("The item has something a move does not carry"),
        "not-mergeable" => tr!("The two items cannot be merged"),
        "not-storable" => tr!("The other vault cannot hold the item"),
        "read-back-mismatch" => tr!("The copy did not read back as written"),
        "same-vault" => tr!("The item is in that vault already"),
        "source-changed" => tr!("The original changed and was kept"),
        "source-gone" => tr!("The original was already gone"),
        "source-not-removed" => tr!("The original may not have been removed"),
        "target-unanswered" => tr!("The other vault did not answer and may hold a copy"),
        "baseline-mac" => tr!("The record of what you approved was changed by something else"),
        "baseline-not-verified" => tr!("The record of what you approved is not verified"),
        "baseline-unreadable" => tr!("The record of what you approved could not be read"),
        "config-not-approved" => tr!("The configuration file waits for your approval"),
        "entry-exists" => tr!("The configuration has an entry of that name"),
        "invalid-name" => tr!("An entry cannot have that name"),
        "invalid-public-key" => tr!("The entry's public key could not be read"),
        "key-gone" => tr!("The agent does not serve the key after the change"),
        "key-unusable" => tr!("The key file could not be loaded"),
        "no-entry" => tr!("The configuration has no such entry"),
        "relative-path" => tr!("The path is not absolute"),
        "reload-failed" => tr!("The agent could not load the changed configuration"),
        "sealing-source-changed" => {
            tr!("The vault that vouches for the configuration reads another source")
        }
        "internal" => tr!("An error in the agent"),
        "refused" => tr!("Not allowed"),
        "unavailable" => tr!("It could not be done"),
        other => other,
    }
    .to_owned()
}

/// How a record was approved, or why it was not: the sentence under its title.
#[must_use]
pub fn how_words(event: &AuditEvent) -> String {
    let approval = event.approval.as_deref().map(approval_words);
    let reason = event_reason_words(event);
    match event.outcome {
        AuditOutcome::Allowed => approval.or(reason),
        _ => reason,
    }
    .unwrap_or_default()
}

/// Whether `event` is a sync or write refused because the vault's source is not approved
/// yet: the agent kept the session on the device.
fn refused_for_its_source(event: &AuditEvent) -> bool {
    event.outcome == AuditOutcome::Refused && event.reason.as_deref() == Some("unapproved-source")
}

/// What a record did, to what: `Sign with infra`, `One-time code of GitHub`.
#[must_use]
pub fn activity_title(event: &AuditEvent) -> String {
    let subject = event.subject.as_deref().filter(|subject| !subject.is_empty());
    match (event.action, subject) {
        (AuditAction::Sign, Some(key)) => tr!("Sign with {key}", key = key),
        (AuditAction::Sign, None) => tr!("Sign").to_owned(),
        (AuditAction::Reveal, Some(item)) => match (event.purpose.as_deref(), &event.program) {
            (Some(field), Some(program)) => tr!(
                "{field} of {item}, given to {program}",
                field = field_words(field),
                item = item,
                program = program
            ),
            (Some(field), None) => {
                tr!("{field} of {item}", field = field_words(field), item = item)
            }
            (None, _) => tr!("Reveal {item}", item = item),
        },
        (AuditAction::Reveal, None) => tr!("Reveal a field").to_owned(),
        (AuditAction::Unlock, Some(name)) => tr!("Unlock {name}", name = name),
        (AuditAction::Unlock, None) => tr!("Unlock").to_owned(),
        (AuditAction::Lock, Some(name)) => tr!("Lock {name}", name = name),
        (AuditAction::Lock, None) => tr!("Lock the keys").to_owned(),
        (AuditAction::Login, Some(account)) => tr!("Log in as {account}", account = account),
        (AuditAction::Login, None) => tr!("Log in").to_owned(),
        (AuditAction::Logout, Some(account)) => tr!("Log out {account}", account = account),
        (AuditAction::Logout, None) => tr!("Log out").to_owned(),
        (AuditAction::Mutate, _) => tr!("Change the agent's keys").to_owned(),
        // The subject of these is the account, not a key.
        (AuditAction::Policy, _) if quick_unlock_turned(event) == Some(true) => {
            tr!("Turn quick unlock on").to_owned()
        }
        (AuditAction::Policy, _) if quick_unlock_turned(event) == Some(false) => {
            tr!("Turn quick unlock off").to_owned()
        }
        // A save of the Settings page, whatever it loosened.
        (AuditAction::Policy, _)
            if event.purpose.as_deref().is_some_and(|purpose| {
                purpose.starts_with(chaveiro_core::config_loosening::SETTINGS_PURPOSE_PREFIX)
            }) =>
        {
            tr!("Change the settings").to_owned()
        }
        // A loosening reload names every key it loosened, and `settings` for the rest.
        (AuditAction::Policy, Some(keys))
            if event.purpose.as_deref().is_some_and(|purpose| {
                purpose.starts_with(chaveiro_core::config_loosening::RELOAD_PURPOSE_PREFIX)
            }) =>
        {
            tr!("Load a configuration that loosens {keys}", keys = keys)
        }
        (AuditAction::Policy, Some(key)) => tr!("Edit the policy of {key}", key = key),
        (AuditAction::Policy, None) => tr!("Edit a key's policy").to_owned(),
        // Refused for a vault source not approved yet: the subject is the server.
        (AuditAction::Write, Some(server)) if refused_for_its_source(event) => {
            tr!("Refuse a write to {server}", server = server)
        }
        (AuditAction::Sync, Some(server)) if refused_for_its_source(event) => {
            tr!("Refuse a sync with {server}", server = server)
        }
        (AuditAction::Write, Some(item)) => write_title(event.purpose.as_deref(), item),
        (AuditAction::Write, None) => tr!("Change the vault").to_owned(),
        (AuditAction::Sync, Some(server)) => tr!("Sync with {server}", server = server),
        (AuditAction::Sync, None) => tr!("Sync the vault").to_owned(),
        (AuditAction::Helper, Some(program)) => tr!("Refuse {program}", program = program),
        (AuditAction::Helper, None) => tr!("Refuse a helper program").to_owned(),
        // Written by a newer agent: what it did has no words here.
        (AuditAction::Unknown, Some(subject)) => {
            tr!("Something newer with {subject}", subject = subject)
        }
        (AuditAction::Unknown, None) => tr!("Something this window does not know").to_owned(),
    }
}

/// The title of a write to `item`: an item, a folder or a whole database, as `purpose`
/// says, in the agent's words for what it did.
fn write_title(purpose: Option<&str>, item: &str) -> String {
    match purpose.and_then(WritePurpose::parse) {
        Some(WritePurpose::Create) => tr!("Create {item}", item = item),
        Some(WritePurpose::CreateNote) => tr!("Create the secure note {item}", item = item),
        Some(WritePurpose::CreateCard) => tr!("Create the card {item}", item = item),
        Some(WritePurpose::CreateIdentity) => tr!("Create the identity {item}", item = item),
        Some(WritePurpose::Trash) => tr!("Move {item} to the trash", item = item),
        Some(WritePurpose::Delete) => tr!("Delete {item} for good", item = item),
        Some(WritePurpose::Restore) => tr!("Restore {item}", item = item),
        Some(WritePurpose::EmptyTrash) => tr!("Empty the recycle bin of {item}", item = item),
        Some(WritePurpose::Import) => tr!("Import {item}", item = item),
        Some(WritePurpose::Export) => tr!("Export to {item}", item = item),
        Some(WritePurpose::CreateDatabase) => tr!("Create the database {item}", item = item),
        Some(WritePurpose::ChangeMasterKey) => {
            tr!("Change the master key of {item}", item = item)
        }
        Some(WritePurpose::CreateFolder) => tr!("Create the folder {item}", item = item),
        Some(WritePurpose::RenameFolder) => tr!("Rename the folder {item}", item = item),
        Some(WritePurpose::MoveFolder) => tr!("Move the folder {item}", item = item),
        Some(WritePurpose::DeleteFolder) => tr!("Delete the folder {item} for good", item = item),
        Some(WritePurpose::TrashFolder) => {
            tr!("Move the folder {item} to the trash", item = item)
        }
        Some(WritePurpose::RestoreFolder) => tr!("Restore the folder {item}", item = item),
        Some(WritePurpose::RestoreHistory) => {
            tr!("Restore an earlier version of {item}", item = item)
        }
        Some(WritePurpose::DeleteHistoryVersion) => {
            tr!("Delete a version of {item}", item = item)
        }
        Some(WritePurpose::DeleteHistory) => tr!("Delete the history of {item}", item = item),
        Some(WritePurpose::CreateSshKey(_)) => tr!("Create the SSH key {item}", item = item),
        Some(WritePurpose::ChangeDatabaseSettings(_)) => {
            tr!("Change the settings of the database {item}", item = item)
        }
        Some(WritePurpose::Move(_)) => tr!("Move {item} to another vault", item = item),
        Some(WritePurpose::Edit(_)) => tr!("Edit {item}", item = item),
        // Written by a newer agent: what it did has no words here.
        None => tr!("Write to {item}", item = item),
    }
}

/// The purpose of a signature with its host, as `chaveiro log` shows them: `login ana at
/// web1.example.com`. `None` when the record names neither.
#[must_use]
pub fn purpose_words(purpose: Option<&str>, host: Option<&str>) -> Option<String> {
    match (purpose, host) {
        (Some(purpose), Some(host)) => {
            Some(tr!("{purpose} at {host}", purpose = purpose, host = host))
        }
        (Some(text), None) | (None, Some(text)) => Some(text.to_owned()),
        (None, None) => None,
    }
}

/// The agent's reason in a refusal `message`, without the operation it opens with, such
/// as `(vault edit "GitHub"): `: the window shows it beside the item already.
#[must_use]
pub fn agent_reason(message: &str) -> &str {
    message
        .strip_prefix("(vault ")
        .and_then(|rest| rest.split_once("): "))
        .map_or(message, |(_, reason)| reason)
}

/// Which write a failure is about, for its words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteKind {
    /// A new login or an edit, saved from the form.
    Save,
    /// A move to the trash.
    Trash,
    /// A removal the vault does for good, with no trash to move the item to.
    Delete,
    /// A trashed item brought back.
    Restore,
    /// A new SSH key, generated or imported.
    NewKey,
    /// A move of an item to another vault.
    Move,
    /// A folder given a new name.
    FolderRename,
    /// A folder moved into another folder, or to the top level.
    FolderMove,
    /// A folder made.
    FolderCreate,
    /// A folder moved to the recycle bin.
    FolderRemove,
    /// A folder deleted for good, in a database with no recycle bin.
    FolderDelete,
    /// A folder brought back from the recycle bin.
    FolderRestore,
    /// An earlier version of an item brought back.
    HistoryRestore,
    /// The recycle bin emptied for good.
    TrashEmpty,
}

impl WriteKind {
    /// The write changes the database as a file and not one server's item: a folder, the
    /// history of an item, or the recycle bin. Its conflict is the whole file's.
    const fn is_database_write(self) -> bool {
        self.is_folder() || matches!(self, Self::HistoryRestore | Self::TrashEmpty)
    }

    /// The write changes a folder, not an item.
    const fn is_folder(self) -> bool {
        matches!(
            self,
            Self::FolderRename
                | Self::FolderMove
                | Self::FolderCreate
                | Self::FolderRemove
                | Self::FolderDelete
                | Self::FolderRestore
        )
    }
}

/// What a move that did not go through means, for the reasons only a move gives: the
/// agent's message names the vaults and the ids, so it is shown whole. `None` for a reason
/// any write gives.
fn move_failure_words(
    reason: Option<&str>,
    not_done: &str,
    message: &str,
) -> Option<(Tone, String)> {
    Some(match reason? {
        // The one outcome that needs the user: the item is in both vaults.
        "source-not-removed" => (
            Tone::Danger,
            tr!(
                "Moved, but the original could not be removed: the item is in both vaults now. \
                 Remove the original yourself.\n{message}",
                message = message
            ),
        ),
        // The original changed during the move: the agent kept both, so neither change is lost.
        "source-changed" => (
            Tone::Danger,
            tr!(
                "Copied, but the original changed during the move, so it was kept: the item is \
                 in both vaults now. Compare them and remove one yourself.\n{message}",
                message = message
            ),
        ),
        // Something else removed the original during the move: only the copy is left.
        "source-gone" => (
            Tone::Caution,
            tr!(
                "Moved, but the original was removed elsewhere during the move: the item is in \
                 the other vault only now.\n{message}",
                message = message
            ),
        ),
        "read-back-mismatch" => (
            Tone::Danger,
            tr!(
                "{not_done}: the copy in the other vault did not read back as written. The \
                 original is where it was.\n{message}",
                not_done = not_done,
                message = message
            ),
        ),
        "same-vault"
        | "not-carried"
        | "not-storable"
        | "named-by-entry"
        | "invalid-folder"
        | "ambiguous-folder"
        | "unreadable-item"
        | "changed-while-asked"
        | "move-in-progress"
        | "no-vault" => (
            Tone::Caution,
            tr!("{not_done}: nothing changed.\n{message}", not_done = not_done, message = message),
        ),
        _ => return None,
    })
}

/// What a move to vault `to` that did not go through means: [`write_failure_words`], with
/// the target named where the user has something to do there.
#[must_use]
pub fn move_to_failure_words(to: &str, error: &DaemonError) -> (Tone, String) {
    let not_done = tr!("Not moved");
    let refusal = match error {
        DaemonError::Refused(refusal) => refusal,
        // The request never reached the agent: nothing was written anywhere.
        DaemonError::NotRunning { .. } | DaemonError::NotSent(_) => {
            return write_failure_words(WriteKind::Move, error);
        }
        // The answer was lost: the agent may have written the copy before that.
        DaemonError::NoAnswer(_) | DaemonError::Failed(_) => {
            return (
                Tone::Danger,
                tr!(
                    "{not_done}, as far as this window knows: {problem} The other vault, {to}, may hold a \
                 copy even so: sync it and look there before you try again.",
                    not_done = not_done,
                    problem = refusal_words(tr!("move it to the other vault"), error),
                    to = to
                ),
            );
        }
    };
    let message = &refusal.message;
    match (refusal.code, refusal.reason.as_deref()) {
        (ErrorCode::VaultLocked, _) | (_, Some("vault-locked")) => (
            Tone::Caution,
            tr!(
                "{not_done}: {to} or the item's own vault is locked. Unlock it, then try again.\n\
                 {message}",
                not_done = not_done,
                to = to,
                message = message
            ),
        ),
        // The target did not answer the write of the copy, so the copy may be there. Any
        // other `unavailable` came before that write and changed nothing.
        (_, Some("target-unanswered")) => (
            Tone::Danger,
            tr!(
                "{not_done}: {to} did not answer the write of the copy. The copy may be there \
                 even so: sync that vault and look there before you try again.\n{message}",
                not_done = not_done,
                to = to,
                message = message
            ),
        ),
        _ => write_failure_words(WriteKind::Move, error),
    }
}

/// What a merge into an item of vault `to`, or the comparison that comes before it, that
/// did not go through means: the reasons only a merge gives, each named, then
/// [`move_to_failure_words`] for the ones a move gives too.
#[must_use]
pub fn merge_failure_words(to: &str, error: &DaemonError) -> (Tone, String) {
    if let DaemonError::Refused(refusal) = error {
        let message = &refusal.message;
        match refusal.reason.as_deref() {
            // An item changed after the comparison: the picks were made against old contents.
            Some("conflict") => {
                return (
                    Tone::Caution,
                    tr!(
                        "Not merged: the item or the one in {to} changed since they were \
                         compared. Nothing changed; the comparison is read again, so pick again.\n\
                         {message}",
                        to = to,
                        message = message
                    ),
                );
            }
            Some("invalid-pick") => {
                return (
                    Tone::Caution,
                    tr!(
                        "Not merged: the picks do not match the fields that differ now. Nothing \
                         changed; the comparison is read again, so pick again.\n{message}",
                        message = message
                    ),
                );
            }
            Some("not-mergeable") => {
                return (
                    Tone::Caution,
                    tr!(
                        "Not merged: an item merges only into one of its own kind (and two SSH \
                         key items only when they hold the same key), and neither item may hold \
                         two fields of one name. Nothing changed.\n{message}",
                        message = message
                    ),
                );
            }
            _ => {}
        }
    }
    move_to_failure_words(to, error)
}

/// What a write that did not go through means, and what to do: the tone to show it in and
/// the words. A denial in the dialog is the user's own answer, so it reads as neutral.
#[must_use]
pub fn write_failure_words(kind: WriteKind, error: &DaemonError) -> (Tone, String) {
    let not_done = match kind {
        WriteKind::Save => tr!("Not saved"),
        WriteKind::Trash => tr!("Not moved to the trash"),
        WriteKind::Delete | WriteKind::FolderDelete => tr!("Not deleted"),
        WriteKind::Restore | WriteKind::FolderRestore | WriteKind::HistoryRestore => {
            tr!("Not restored")
        }
        WriteKind::TrashEmpty => tr!("Not emptied"),
        WriteKind::NewKey | WriteKind::FolderCreate => tr!("Not created"),
        WriteKind::Move | WriteKind::FolderMove => tr!("Not moved"),
        WriteKind::FolderRename => tr!("Not renamed"),
        WriteKind::FolderRemove => tr!("Not moved to the recycle bin"),
    };
    // The action as the verb phrase after "before you" and "then": an infinitive in
    // Portuguese.
    let again = match kind {
        WriteKind::Save => tr!("save again"),
        WriteKind::Trash
        | WriteKind::Delete
        | WriteKind::Restore
        | WriteKind::Move
        | WriteKind::FolderRename
        | WriteKind::FolderMove
        | WriteKind::FolderCreate
        | WriteKind::FolderRemove
        | WriteKind::FolderDelete
        | WriteKind::FolderRestore
        | WriteKind::HistoryRestore
        | WriteKind::TrashEmpty => tr!("try again"),
        WriteKind::NewKey => tr!("create it again"),
    };
    let DaemonError::Refused(refusal) = error else {
        let doing = match kind {
            WriteKind::Save => tr!("save"),
            WriteKind::Trash => tr!("move it to the trash"),
            WriteKind::Delete => tr!("delete it for good"),
            WriteKind::Restore => tr!("restore it"),
            WriteKind::NewKey => tr!("create the key"),
            WriteKind::Move => tr!("move it to the other vault"),
            WriteKind::FolderRename => tr!("rename the folder"),
            WriteKind::FolderMove => tr!("move the folder"),
            WriteKind::FolderCreate => tr!("make the folder"),
            WriteKind::FolderRemove => tr!("move the folder to the recycle bin"),
            WriteKind::FolderDelete => tr!("delete the folder for good"),
            WriteKind::FolderRestore => tr!("restore the folder"),
            WriteKind::HistoryRestore => tr!("restore the version"),
            WriteKind::TrashEmpty => tr!("empty the recycle bin"),
        };
        return (Tone::Danger, refusal_words(doing, error));
    };
    let reason = refusal.reason.as_deref();
    if kind == WriteKind::Move
        && let Some(words) = move_failure_words(reason, not_done, &refusal.message)
    {
        return words;
    }
    match (refusal.code, reason) {
        (ErrorCode::NotApproved, Some("user-denied") | None) => {
            (Tone::Neutral, tr!("{not_done}: denied in the dialog.", not_done = not_done))
        }
        (ErrorCode::NotApproved, Some("cancelled")) => {
            (Tone::Neutral, tr!("{not_done}: the request was withdrawn.", not_done = not_done))
        }
        (ErrorCode::NotApproved, Some(reason)) => (
            Tone::Neutral,
            tr!(
                "{not_done}: {why}. Nothing changed; {again} to ask once more.",
                not_done = not_done,
                why = not_approved_words(Some(reason), &refusal.message),
                again = again
            ),
        ),
        (ErrorCode::UnknownRequest, _) => (
            Tone::Caution,
            tr!("The agent is older than this window and cannot change the vault. Restart it: \
                 `chaveiro stop`, then start `chaveiro-agent`.")
            .to_owned(),
        ),
        (ErrorCode::VaultLocked, _) => (
            Tone::Caution,
            tr!(
                "{not_done}: the vault is locked. Unlock it, then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        (ErrorCode::VaultLoggedOut, _) => (
            Tone::Caution,
            tr!(
                "{not_done}: no account is logged in on this device. Log in, then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        // The folder reasons come before the item ones that share a name with them: a
        // conflict of a folder is the whole database, and `unavailable` is a file.
        (_, Some("folder-not-found" | "folder-trashed" | "folder-not-trashed"))
            if kind.is_folder() =>
        {
            (
                Tone::Caution,
                tr!(
                    "{not_done}: the folder is no longer where this window listed it. The list \
                     is read again.",
                    not_done = not_done
                ),
            )
        }
        (
            _,
            Some(
                "ambiguous-folder"
                | "invalid-folder-name"
                | "invalid-folder"
                | "nothing-to-change"
                | "name-taken"
                | "named-by-entry"
                | "not-a-keepass-database"
                | "no-history"
                | "unknown-version"
                | "nothing-to-empty",
            ),
        ) if kind.is_database_write() => (
            Tone::Caution,
            tr!(
                "{not_done}: nothing changed.\n{message}",
                not_done = not_done,
                message = refusal.message
            ),
        ),
        // An item written into a folder of the account (a save or a new key that names one):
        // two folders share the name, so nothing was written and the message says how many.
        // An item whose id another has: the message says what to do in a KeePass program.
        (_, Some("ambiguous-folder" | "unreadable-item")) => (
            Tone::Caution,
            tr!(
                "{not_done}: nothing changed.\n{message}",
                not_done = not_done,
                message = refusal.message
            ),
        ),
        (_, Some("conflict")) if kind == WriteKind::HistoryRestore => (
            Tone::Caution,
            tr!(
                "{not_done}: the item changed in the database since this window read it, so \
                 nothing was written. The versions are read again; look at them, then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        (_, Some("conflict")) if kind == WriteKind::TrashEmpty => (
            Tone::Caution,
            tr!(
                "{not_done}: the recycle bin changed in the database since this window read it, \
                 so nothing was deleted. Look at the trash again, then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        (_, Some("conflict")) if kind.is_folder() => (
            Tone::Caution,
            tr!(
                "{not_done}: the database changed elsewhere since this window read it, so \
                 nothing was written. The folders are read again; make the change again.",
                not_done = not_done
            ),
        ),
        (_, Some("unavailable")) if kind.is_folder() => (
            Tone::Danger,
            tr!(
                "{not_done}: the database could not be read or written. The folders are read \
                 again; look at them before you {again}.\n{message}",
                not_done = not_done,
                again = again,
                message = refusal.message
            ),
        ),
        (_, Some("unavailable")) if kind.is_database_write() => (
            Tone::Danger,
            tr!(
                "{not_done}: the database could not be read or written. Look at it again before \
                 you {again}.\n{message}",
                not_done = not_done,
                again = again,
                message = refusal.message
            ),
        ),
        (_, Some("conflict")) => (
            Tone::Caution,
            tr!(
                "{not_done}: the item changed on another device since the last sync. Sync \
                 (Ctrl+R) to bring the newer version, then make the change again.",
                not_done = not_done
            ),
        ),
        (_, Some("item-missing" | "unknown-item")) => (
            Tone::Caution,
            tr!(
                "{not_done}: the item is no longer in the vault. Sync (Ctrl+R) to see what is left.",
                not_done = not_done
            ),
        ),
        (_, Some("login-required")) => (
            Tone::Caution,
            tr!(
                "{not_done}: the server wants a new login. Log in again, then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        // The server asked for nothing: the agent could not read its tokens from the keyring.
        (_, Some("keyring-unavailable")) => (
            Tone::Caution,
            tr!(
                "{not_done}: the keyring was not in use when the agent started, so its stored \
                 login was not read. Unlock the keyring and restart the agent, or log in again, \
                 then {again}.",
                not_done = not_done,
                again = again
            ),
        ),
        (_, Some("refused" | "not-a-login")) => (
            Tone::Caution,
            tr!(
                "{not_done}: the account cannot change this item here.\n{message}",
                not_done = not_done,
                message = refusal.message
            ),
        ),
        (_, Some("unavailable")) => (
            Tone::Danger,
            tr!(
                "{not_done}: the server did not answer. If it may have taken the change, sync \
                 (Ctrl+R) and look before you {again}.\n{message}",
                not_done = not_done,
                again = again,
                message = refusal.message
            ),
        ),
        _ => (
            Tone::Danger,
            tr!("{not_done}: {message}", not_done = not_done, message = refusal.message),
        ),
    }
}

#[cfg(test)]
mod tests {
    use chaveiro_proto::SshKeyPolicy;

    use super::*;

    fn refused(code: ErrorCode, reason: Option<&str>) -> DaemonError {
        let error = ControlError::new(code, "(vault edit \"Acme\"): expected a personal item");
        DaemonError::Refused(match reason {
            Some(reason) => error.with_reason(reason),
            None => error,
        })
    }

    #[test]
    fn an_agent_reason_drops_the_operation_it_opens_with() {
        assert_eq!(
            agent_reason("(vault edit \"Acme (shared)\"): (vault write): expected a personal item"),
            "(vault write): expected a personal item"
        );
        assert_eq!(agent_reason("no operation here"), "no operation here");
    }

    #[test]
    fn write_failures_say_what_to_do_and_a_denial_is_neutral() {
        let cases = [
            (
                WriteKind::Save,
                refused(ErrorCode::NotApproved, Some("user-denied")),
                Tone::Neutral,
                "Not saved: denied in the dialog.",
            ),
            (
                WriteKind::Trash,
                refused(ErrorCode::NotApproved, None),
                Tone::Neutral,
                "Not moved to the trash: denied in the dialog.",
            ),
            (
                WriteKind::Delete,
                refused(ErrorCode::NotApproved, None),
                Tone::Neutral,
                "Not deleted: denied in the dialog.",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::NotApproved, Some("timeout")),
                Tone::Neutral,
                "the dialog timed out",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::Failed, Some("conflict")),
                Tone::Caution,
                "changed on another device",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::Failed, Some("item-missing")),
                Tone::Caution,
                "no longer in the vault",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::VaultLocked, Some("vault-locked")),
                Tone::Caution,
                "Unlock it, then save again",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::UnknownRequest, None),
                Tone::Caution,
                "older than this window",
            ),
            (
                WriteKind::Trash,
                refused(ErrorCode::Failed, Some("refused")),
                Tone::Caution,
                "expected a personal item",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::Failed, Some("login-required")),
                Tone::Caution,
                "the server wants a new login",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::Failed, Some("keyring-unavailable")),
                Tone::Caution,
                "the keyring was not in use when the agent started, so its stored login was \
                 not read. Unlock the keyring and restart the agent, or log in again, then \
                 save again.",
            ),
            (
                WriteKind::Save,
                refused(ErrorCode::Failed, Some("unavailable")),
                Tone::Danger,
                "did not answer",
            ),
            (
                WriteKind::Save,
                DaemonError::NotRunning { endpoint: "e".into() },
                Tone::Danger,
                "agent is not running",
            ),
            (
                WriteKind::Restore,
                refused(ErrorCode::NotApproved, Some("user-denied")),
                Tone::Neutral,
                "Not restored: denied in the dialog.",
            ),
            (
                WriteKind::Restore,
                DaemonError::Failed("(socket): broken pipe".into()),
                Tone::Danger,
                "restore it",
            ),
            (
                WriteKind::NewKey,
                refused(ErrorCode::NotApproved, Some("user-denied")),
                Tone::Neutral,
                "Not created: denied in the dialog.",
            ),
            (
                WriteKind::NewKey,
                DaemonError::Failed("(key file k): no such file".into()),
                Tone::Danger,
                "Could not create the key: (key file k): no such file",
            ),
        ];
        for (kind, error, tone, words) in cases {
            let (got_tone, text) = write_failure_words(kind, &error);
            assert!(
                got_tone == tone && text.contains(words),
                "({kind:?}, {error:?}): expected {tone:?} with {words:?} | received: {got_tone:?}, {text:?}"
            );
        }
    }

    /// #385: a folder name that two folders of the account share reads as nothing written,
    /// with the agent's message (it names the count), whichever write asked for it.
    #[test]
    fn a_folder_name_two_folders_share_is_a_caution_that_shows_the_count() {
        let message = "(vault edit \"Acme\"): (folder \"Work\"): expected a name that one folder \
                       has | received: 2 folders with it; rename all but one in the web vault \
                       first";
        let error = DaemonError::Refused(
            ControlError::new(ErrorCode::Failed, message).with_reason("ambiguous-folder"),
        );
        for (kind, not_done) in [
            (WriteKind::Save, "Not saved"),
            (WriteKind::NewKey, "Not created"),
            (WriteKind::Move, "Not moved"),
        ] {
            let (tone, text) = write_failure_words(kind, &error);
            assert!(
                tone == Tone::Caution
                    && text.starts_with(&format!("{not_done}: nothing changed."))
                    && text.contains("received: 2 folders with it"),
                "({kind:?}): expected a caution that says nothing changed and shows the count | \
                 received: {tone:?}, {text:?}"
            );
        }
        let (tone, text) = move_to_failure_words("work", &error);
        assert!(
            tone == Tone::Caution
                && text.starts_with("Not moved: nothing changed.")
                && text.contains("received: 2 folders with it"),
            "(move to work): expected a caution that says nothing changed and shows the count | \
             received: {tone:?}, {text:?}"
        );
    }

    #[test]
    fn a_merge_that_did_not_go_through_names_the_reason_only_a_merge_gives() {
        let refused = |reason: &str| {
            DaemonError::Refused(
                ControlError::new(ErrorCode::Failed, "(vault move \"GitHub\"): the agent's words")
                    .with_reason(reason),
            )
        };
        for (reason, says) in [
            ("conflict", "changed since they were compared"),
            ("invalid-pick", "picks do not match the fields that differ now"),
            ("not-mergeable", "an item merges only into one of its own kind"),
        ] {
            let (tone, text) = merge_failure_words("work", &refused(reason));
            assert!(
                tone == Tone::Caution
                    && text.starts_with("Not merged:")
                    && text.contains(says)
                    && text.contains("the agent's words"),
                "(merge refused as {reason}): expected a caution that says {says:?} and carries \
                 the agent's message | received: {tone:?}, {text:?}"
            );
        }
        // A reason a move gives too reads as the move's words, naming the target.
        let (tone, text) = merge_failure_words("work", &refused("target-unanswered"));
        assert!(
            tone == Tone::Danger && text.contains("work did not answer the write of the copy"),
            "(target-unanswered): expected the move's words | received: {tone:?}, {text:?}"
        );
    }

    #[test]
    fn folder_failures_name_the_action_and_show_the_agents_message_only_where_it_helps() {
        let cli_hint = "`chaveiro vault folder list` shows them";
        let message = format!("(vault folder rename \"Work\"): expected a name | {cli_hint}");
        let with_reason = |code: ErrorCode, reason: &str| {
            DaemonError::Refused(ControlError::new(code, message.clone()).with_reason(reason))
        };
        let cases = [
            (
                WriteKind::FolderRename,
                with_reason(ErrorCode::Failed, "folder-not-found"),
                Tone::Caution,
                "Not renamed: the folder is no longer where this window listed it",
                false,
            ),
            (
                WriteKind::FolderRestore,
                with_reason(ErrorCode::Failed, "folder-not-trashed"),
                Tone::Caution,
                "Not restored: the folder is no longer where this window listed it",
                false,
            ),
            (
                WriteKind::FolderMove,
                with_reason(ErrorCode::Failed, "name-taken"),
                Tone::Caution,
                "Not moved: nothing changed.\n(vault folder rename",
                true,
            ),
            (
                WriteKind::FolderRemove,
                with_reason(ErrorCode::Failed, "named-by-entry"),
                Tone::Caution,
                "Not moved to the recycle bin: nothing changed.",
                true,
            ),
            (
                WriteKind::FolderDelete,
                with_reason(ErrorCode::Failed, "conflict"),
                Tone::Caution,
                "Not deleted: the database changed elsewhere since this window read it, so \
                 nothing was written.",
                false,
            ),
            (
                WriteKind::FolderRename,
                with_reason(ErrorCode::Failed, "unavailable"),
                Tone::Danger,
                "Not renamed: the database could not be read or written.",
                true,
            ),
            (
                WriteKind::FolderRename,
                with_reason(ErrorCode::NotApproved, "user-denied"),
                Tone::Neutral,
                "Not renamed: denied in the dialog.",
                false,
            ),
            (
                WriteKind::FolderRename,
                DaemonError::Failed("(socket): broken pipe".into()),
                Tone::Danger,
                "rename the folder",
                false,
            ),
        ];
        for (kind, error, tone, words, shows_message) in cases {
            let (got_tone, text) = write_failure_words(kind, &error);
            assert!(
                got_tone == tone && text.contains(words),
                "({kind:?}, {error:?}): expected {tone:?} with {words:?} | received: {got_tone:?}, {text:?}"
            );
            assert_eq!(
                text.contains(cli_hint),
                shows_message,
                "({kind:?}): expected the agent's message {} | received: {text:?}",
                if shows_message { "shown" } else { "left out" }
            );
        }
    }

    #[test]
    fn history_and_recycle_bin_failures_name_the_action_and_show_the_agents_message_only_where_it_helps()
     {
        let hint = "`chaveiro vault history` lists them";
        let message = format!("(vault history restore \"Intranet\"): expected a version | {hint}");
        let with_reason = |code: ErrorCode, reason: &str| {
            DaemonError::Refused(ControlError::new(code, message.clone()).with_reason(reason))
        };
        let cases = [
            (
                WriteKind::HistoryRestore,
                with_reason(ErrorCode::Failed, "unknown-version"),
                Tone::Caution,
                "Not restored: nothing changed.\n(vault history restore",
                true,
            ),
            (
                WriteKind::HistoryRestore,
                with_reason(ErrorCode::Failed, "nothing-to-change"),
                Tone::Caution,
                "Not restored: nothing changed.",
                true,
            ),
            (
                WriteKind::HistoryRestore,
                with_reason(ErrorCode::Failed, "conflict"),
                Tone::Caution,
                "Not restored: the item changed in the database since this window read it, so \
                 nothing was written. The versions are read again",
                false,
            ),
            (
                WriteKind::HistoryRestore,
                with_reason(ErrorCode::Failed, "unavailable"),
                Tone::Danger,
                "Not restored: the database could not be read or written. Look at it again \
                 before you try again.",
                true,
            ),
            (
                WriteKind::HistoryRestore,
                with_reason(ErrorCode::NotApproved, "user-denied"),
                Tone::Neutral,
                "Not restored: denied in the dialog.",
                false,
            ),
            (
                WriteKind::TrashEmpty,
                with_reason(ErrorCode::Failed, "nothing-to-empty"),
                Tone::Caution,
                "Not emptied: nothing changed.",
                true,
            ),
            (
                WriteKind::TrashEmpty,
                with_reason(ErrorCode::Failed, "conflict"),
                Tone::Caution,
                "Not emptied: the recycle bin changed in the database since this window read \
                 it, so nothing was deleted.",
                false,
            ),
            (
                WriteKind::TrashEmpty,
                with_reason(ErrorCode::NotApproved, "user-denied"),
                Tone::Neutral,
                "Not emptied: denied in the dialog.",
                false,
            ),
            (
                WriteKind::TrashEmpty,
                DaemonError::Failed("(socket): broken pipe".into()),
                Tone::Danger,
                "empty the recycle bin",
                false,
            ),
        ];
        for (kind, error, tone, words, shows_message) in cases {
            let (got_tone, text) = write_failure_words(kind, &error);
            assert!(
                got_tone == tone && text.contains(words),
                "({kind:?}, {error:?}): expected {tone:?} with {words:?} | received: {got_tone:?}, {text:?}"
            );
            assert_eq!(
                text.contains(hint),
                shows_message,
                "({kind:?}): expected the agent's message {} | received: {text:?}",
                if shows_message { "shown" } else { "left out" }
            );
        }
    }

    #[test]
    fn durations_use_at_most_two_units() {
        assert_eq!(human_duration(45), "45s");
        assert_eq!(human_duration(720), "12m");
        assert_eq!(human_duration(3600), "1h");
        assert_eq!(human_duration(11_520), "3h 12m");
        assert_eq!(human_duration(172_800), "2d");
        assert_eq!(human_duration(187_200), "2d 4h");
    }

    #[test]
    fn a_fresh_sync_says_just_now() {
        assert_eq!(synced_words(5), "synced just now");
        assert_eq!(synced_words(300), "synced 5m ago");
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Locked,
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: vec!["screen-lock".into()],
                origins: vec!["local".into(), "forwarded:*.example.com".into()],
                gui_only: false,
                burst: true,
                sign_session: "off".to_owned(),
            },
            policy_edit: None,
            certificate: None,
        }
    }

    #[test]
    fn a_key_reads_as_its_state_origin_and_policy() {
        let key = sample_key();
        let in_state = |state| key_state_words(&SshKey { state, ..sample_key() });
        assert_eq!(in_state(SshKeyState::Locked), "Locked");
        assert_eq!(
            in_state(SshKeyState::Unlocked { remaining_seconds: Some(28_740) }),
            "Unlocked · 7h 59m left"
        );
        assert_eq!(in_state(SshKeyState::Unlocked { remaining_seconds: None }), "Unlocked");
        assert_eq!(in_state(SshKeyState::OnDevice), "Signs on its device");
        assert_eq!(in_state(SshKeyState::Other), "Unknown state");
        let newer = SshKey { source: SshKeySource::Other, ..sample_key() };
        assert_eq!(key_origin_words(&newer), "ED25519", "(source of a newer agent)");
        // An agent too old to say whether a passphrase protects the file.
        assert_eq!(key_state_words(&SshKey { passphrase: None, ..sample_key() }), "Locked");
        assert_eq!(
            key_state_words(&SshKey { passphrase: Some(false), ..sample_key() }),
            "No passphrase",
            "(key file nothing protects): expected no \"Locked\""
        );
        assert_eq!(key_origin_words(&key), "ED25519 · key file");
        assert_eq!(
            policy_words(&key, &[]),
            "One click per use · kept unlocked 8h · locks on screen lock"
        );
        assert_eq!(origins_words(&key), "this computer, forwarded from *.example.com");
        let vault_key = SshKey {
            source: SshKeySource::Vault,
            policy: SshKeyPolicy {
                origins: Vec::new(),
                relock_on: Vec::new(),
                ..key.policy.clone()
            },
            ..key
        };
        assert_eq!(key_origin_words(&vault_key), "ED25519 · vault");
        assert_eq!(origins_words(&vault_key), "nowhere");
    }

    /// Regression: a key that may sign without asking read as one that asks every time.
    #[test]
    fn a_key_says_the_signing_sessions_it_offers_and_those_in_force() {
        let mut key = sample_key();
        key.policy.relock_on.clear();
        key.policy.sign_session = "1h".to_owned();
        let session = |key: &str| SignSessionStatus {
            key: key.to_owned(),
            origin: "local".into(),
            namespace: "git".into(),
            program: "bash".into(),
            pid: 4242,
            remaining_seconds: 3540,
        };
        assert_eq!(
            policy_words(&key, &[session("work"), session("another")]),
            "One click per use · kept unlocked 8h · signing sessions up to 1h\n\
             bash signs without asking for 59m more",
        );
    }

    #[test]
    fn a_security_key_reads_as_one_and_has_no_retention_in_its_policy() {
        let security_key = SshKey {
            source: SshKeySource::SecurityKey,
            state: SshKeyState::OnDevice,
            policy: SshKeyPolicy {
                retain: "never".into(),
                relock_on: vec!["screen-lock".into()],
                ..sample_key().policy
            },
            ..sample_key()
        };
        assert_eq!(key_origin_words(&security_key), "ED25519 · security key");
        let enclave_key = SshKey { source: SshKeySource::SecureEnclave, ..security_key.clone() };
        assert_eq!(key_origin_words(&enclave_key), "ED25519 · Secure Enclave");
        assert_eq!(
            policy_words(&enclave_key, &[]),
            "One click per use",
            "(Secure Enclave policy): expected the approval alone, nothing kept unlocked or locked"
        );
        assert_eq!(
            policy_words(&security_key, &[]),
            "One click per use",
            "(security key policy): expected the approval alone, nothing kept unlocked or locked"
        );
    }

    const NOW: u64 = 1_796_652_000;

    fn certified(
        state: SshKeyCertificateState,
        principals: &[&str],
        valid_after: u64,
        valid_before: Option<u64>,
    ) -> SshKey {
        SshKey {
            certificate: Some(chaveiro_proto::SshKeyCertificate {
                state,
                problem: None,
                details: Some(chaveiro_proto::SshKeyCertificateDetails {
                    key_id: "alice@example.com".into(),
                    serial: 7,
                    principals: principals.iter().map(|name| (*name).to_owned()).collect(),
                    valid_after,
                    valid_before,
                    authority: "SHA256:authority".into(),
                }),
            }),
            ..sample_key()
        }
    }

    #[test]
    fn a_key_without_a_certificate_has_no_certificate_line() {
        assert_eq!(certificate_words(&sample_key(), NOW), None);
    }

    #[test]
    fn a_certificate_in_good_standing_reads_plain_and_one_ending_within_a_day_warns() {
        let offered = |end| {
            certificate_words(
                &certified(SshKeyCertificateState::Offered, &["alice", "deploy"], 0, end),
                NOW,
            )
        };
        assert_eq!(
            offered(Some(NOW + 3 * 86_400 + 4 * 3600)),
            Some(("Certificate · alice, deploy · expires in 3d 4h".to_owned(), Tone::Neutral))
        );
        assert_eq!(
            offered(None),
            Some(("Certificate · alice, deploy · no expiry".to_owned(), Tone::Neutral))
        );
        // The line is plain up to a second beyond a day, and warns from a day.
        assert_eq!(offered(Some(NOW + 86_401)).unwrap().1, Tone::Neutral, "(a day and a second)");
        assert_eq!(
            offered(Some(NOW + 86_400)),
            Some(("Certificate · alice, deploy · expires in 1d".to_owned(), Tone::Caution))
        );
        assert_eq!(
            offered(Some(NOW + 5_400)).unwrap().0,
            "Certificate · alice, deploy · expires in 1h 30m"
        );
    }

    #[test]
    fn a_lapsed_or_future_certificate_warns_and_says_it_is_not_offered() {
        let expired = certified(SshKeyCertificateState::Expired, &[], 0, Some(NOW - 7_200));
        assert_eq!(
            certificate_words(&expired, NOW),
            Some((
                "Certificate · any user · expired 2h ago, not offered".to_owned(),
                Tone::Caution
            ))
        );
        let future = certified(
            SshKeyCertificateState::NotYetValid,
            &["alice"],
            NOW + 600,
            Some(NOW + 9_000),
        );
        assert_eq!(
            certificate_words(&future, NOW),
            Some(("Certificate · alice · valid in 10m, not offered yet".to_owned(), Tone::Caution))
        );
    }

    #[test]
    fn an_unusable_certificate_shows_the_reason_the_agent_gave() {
        let key = SshKey {
            certificate: Some(chaveiro_proto::SshKeyCertificate {
                state: SshKeyCertificateState::Unusable,
                problem: Some("(certificate file): expected one for this key".into()),
                details: None,
            }),
            ..sample_key()
        };
        assert_eq!(
            certificate_words(&key, NOW),
            Some((
                "Certificate not offered: (certificate file): expected one for this key".to_owned(),
                Tone::Caution
            ))
        );
    }

    #[test]
    fn many_principals_are_cut_short_with_an_ellipsis() {
        let names: Vec<String> = (0..30).map(|number| format!("user{number}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let key = certified(SshKeyCertificateState::Offered, &refs, 0, None);

        let (line, _) = certificate_words(&key, NOW).unwrap();

        let who = line.trim_start_matches("Certificate · ").trim_end_matches(" · no expiry");
        assert!(who.chars().count() <= MAX_PRINCIPAL_CHARACTERS, "(principals): received: {who}");
        assert!(who.ends_with('…'), "(principals): expected an ellipsis | received: {who}");
        assert_eq!(elide("short", 48), "short");
    }

    #[test]
    fn gates_and_retentions_have_words_and_unknown_ones_pass_through() {
        assert_eq!(gate_words("none"), "No approval");
        assert_eq!(gate_words("passphrase"), "Passphrase every use");
        assert_eq!(gate_words("master"), "Master password every use");
        assert_eq!(gate_words("hologram"), "hologram");
        assert_eq!(retention_words("never"), "never kept unlocked");
        assert_eq!(retention_words("session"), "kept unlocked until logout");
    }

    #[test]
    fn refusals_say_what_happened_in_plain_words() {
        let refused = |code, message: &str| DaemonError::Refused(ControlError::new(code, message));
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(
                    ErrorCode::NotApproved,
                    "(vault unlock): expected the master password in the dialog | received: the dialog was denied"
                )
            ),
            "Did not unlock: the dialog was closed without approving."
        );
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(ErrorCode::NotApproved, "x | received: no answer in time")
            ),
            "Did not unlock: the dialog timed out."
        );
        assert_eq!(
            refusal_words(
                "unlock",
                &refused(ErrorCode::NotApproved, "x | received: a wrong one too many times")
            ),
            "Did not unlock: the password was wrong too many times."
        );
        // A reason wins over the words of the message.
        let with_reason = |reason: &str| {
            DaemonError::Refused(
                ControlError::new(ErrorCode::NotApproved, "no answer in time").with_reason(reason),
            )
        };
        for (reason, words) in [
            ("user-denied", "Did not show it: the dialog was closed without approving."),
            ("timeout", "Did not show it: the dialog timed out."),
            ("too-many-attempts", "Did not show it: the password was wrong too many times."),
            ("no-prompter", "Did not show it: the agent could not show its dialog."),
            ("cancelled", "Did not show it: the request was cancelled."),
            ("not-asked", "Did not show it: it needs an approval in the agent's dialog."),
            (
                "recently-denied",
                "Did not show it: the same request was refused a moment ago; try again shortly.",
            ),
            ("from-the-future", "Did not show it: the dialog was closed without approving."),
        ] {
            assert_eq!(refusal_words("show it", &with_reason(reason)), words, "reason {reason}");
        }
        assert!(
            refusal_words("log in", &refused(ErrorCode::KdfChanged, "(server KDF): weaker"))
                .contains("--accept-kdf-change")
        );
        let sso_required = DaemonError::Refused(
            ControlError::new(ErrorCode::Failed, "SSO sign-in is required")
                .with_reason(chaveiro_proto::sso_required_reason(None)),
        );
        assert!(
            refusal_words("log in", &sso_required)
                .contains("Run `chaveiro vault login --sso` in a terminal.")
        );
        let kdf_changed = refused(ErrorCode::KdfChanged, "(server KDF): weaker");
        for (error, command) in [
            (&kdf_changed, "run `chaveiro vault login --accept-kdf-change --vault work`."),
            (&sso_required, "Run `chaveiro vault login --sso --vault work` in a terminal."),
        ] {
            let words = refusal_words_in(Some("work"), "log in", error);
            assert!(words.contains(command), "(work): expected {command:?} | received: {words}");
        }
        assert!(
            refusal_words("sync", &refused(ErrorCode::UnknownRequest, "x"))
                .contains("older than this window")
        );
        assert_eq!(
            refusal_words("sync", &refused(ErrorCode::Failed, "offline")),
            "Could not sync: offline"
        );
        assert_eq!(
            refusal_words("sync", &DaemonError::Failed("broken pipe".into())),
            "Could not sync: broken pipe"
        );
        assert_eq!(
            refusal_words("lock", &DaemonError::NoAnswer("no answer within 10s".into())),
            "Could not lock: no answer within 10s"
        );
        assert_eq!(
            refusal_words("lock", &DaemonError::NotRunning { endpoint: "e".into() }),
            "Could not lock: the agent is not running."
        );
    }

    #[test]
    fn ages_read_in_one_unit_and_old_ones_as_a_date() {
        let then = 1_796_663_354; // 2026-12-07 17:09:14 UTC
        for (seconds, words) in [
            (0, "just now"),
            (59, "just now"),
            (60, "1m ago"),
            (119, "1m ago"),
            (3599, "59m ago"),
            (3600, "1h ago"),
            (86_399, "23h ago"),
            (86_400, "1d ago"),
            (13 * 86_400 + 5, "13d ago"),
        ] {
            assert_eq!(
                ago_words(seconds).as_deref(),
                Some(words),
                "(age {seconds}s): expected {words}"
            );
        }
        assert_eq!(ago_words(14 * 86_400), None, "(two weeks old): expected the date instead");
        assert_eq!(date_words(then, Some(-10_800)), "2026-12-07");
        // 17:09 UTC is the next day eight hours east.
        assert_eq!(date_words(then, Some(8 * 3600)), "2026-12-08");
    }

    #[test]
    fn an_exact_time_is_local_with_its_offset_or_else_utc() {
        let then = 1_796_663_354; // 2026-12-07 17:09:14 UTC
        assert_eq!(absolute_words(then, Some(-10_800)), "2026-12-07 14:09:14 UTC-03:00");
        assert_eq!(absolute_words(then, None), "2026-12-07 17:09:14 UTC");
    }

    #[test]
    fn fields_origins_and_approvals_read_in_words_and_unknown_ones_pass_through() {
        assert_eq!(field_words("totp"), "One-time code");
        assert_eq!(field_words("username"), "User name");
        assert_eq!(field_words("card-number"), "Card number");
        assert_eq!(field_words("from-the-future"), "from-the-future");
        for (origin, words) in [
            ("local", "Local"),
            ("wsl", "WSL"),
            ("wsl:Ubuntu-24.04", "WSL Ubuntu-24.04"),
            ("forwarded:bastion.example.com", "Forwarded from bastion.example.com"),
            ("unknown", "Unknown origin"),
            ("container", "Container"),
            ("container:docker-3f2a9c1d4e5b", "Container docker-3f2a9c1d4e5b"),
            ("container:user:[4026532456]", "Container user:[4026532456]"),
            ("container:unreadable", "Container, namespaces unreadable"),
            ("container:", "container:"),
            ("wsl:", "wsl:"),
            ("somewhere-new", "somewhere-new"),
        ] {
            assert_eq!(origin_words(origin), words, "(origin {origin})");
        }
        assert_eq!(approval_words("confirm"), "Approved in the dialog");
        assert_eq!(approval_words("window"), "Approved by a click in this window");
        assert_eq!(approval_words("telepathy"), "telepathy");
        assert_eq!(reason_words("no-prompter"), "No dialog could open");
        assert_eq!(reason_words("from-the-future"), "from-the-future");
    }

    #[test]
    fn every_reason_the_agent_writes_has_words_of_its_own() {
        for &reason in chaveiro_core::audit::AUDIT_REASONS {
            assert_ne!(
                reason_words(reason),
                reason,
                "(reason {reason}): expected words of its own | received: the raw identifier"
            );
        }
    }

    #[test]
    fn a_write_is_titled_by_what_it_did_and_an_unknown_one_is_no_edit() {
        let cases = [
            ("restore", "Restore GitHub"),
            ("create note", "Create the secure note GitHub"),
            ("create card", "Create the card GitHub"),
            ("create identity", "Create the identity GitHub"),
            ("create ssh-key", "Create the SSH key GitHub"),
            ("create ssh-key SHA256:0b9c1a6e", "Create the SSH key GitHub"),
            ("empty trash", "Empty the recycle bin of GitHub"),
            ("change database settings", "Change the settings of the database GitHub"),
            ("change database settings: name", "Change the settings of the database GitHub"),
            ("create database", "Create the database GitHub"),
            ("change master key", "Change the master key of GitHub"),
            ("rename folder", "Rename the folder GitHub"),
            ("move folder", "Move the folder GitHub"),
            ("delete folder", "Delete the folder GitHub for good"),
            ("trash folder", "Move the folder GitHub to the trash"),
            ("restore folder", "Restore the folder GitHub"),
            ("restore history", "Restore an earlier version of GitHub"),
            ("delete history version", "Delete a version of GitHub"),
            ("delete history", "Delete the history of GitHub"),
            ("move to \"home\"", "Move GitHub to another vault"),
            ("move to \"home\": started", "Move GitHub to another vault"),
            ("edit name", "Edit GitHub"),
            // Written by an agent newer than the window.
            ("polish", "Write to GitHub"),
        ];
        for (purpose, title) in cases {
            let event = AuditEvent {
                subject: Some("GitHub".into()),
                purpose: Some(purpose.into()),
                ..event_of(AuditAction::Write, AuditOutcome::Allowed)
            };
            assert_eq!(activity_title(&event), title, "({purpose}): expected its own words");
        }
    }

    fn event_of(action: AuditAction, outcome: AuditOutcome) -> AuditEvent {
        AuditEvent::new(action, outcome)
    }

    #[test]
    fn a_record_reads_as_a_title_and_how_it_went() {
        let signed = AuditEvent {
            subject: Some("infra".into()),
            approval: Some("confirm".into()),
            ..event_of(AuditAction::Sign, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&signed), "Sign with infra");
        assert_eq!(how_words(&signed), "Approved in the dialog");

        let refused = AuditEvent {
            subject: Some("infra".into()),
            reason: Some("origin-not-allowed".into()),
            approval: None,
            ..event_of(AuditAction::Sign, AuditOutcome::Refused)
        };
        assert_eq!(how_words(&refused), "The key does not allow requests from there");

        let revealed = AuditEvent {
            subject: Some("GitHub".into()),
            purpose: Some("totp".into()),
            approval: Some("window".into()),
            ..event_of(AuditAction::Reveal, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&revealed), "One-time code of GitHub");

        let locked = AuditEvent {
            reason: Some("screen-lock".into()),
            ..event_of(AuditAction::Lock, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&locked), "Lock the keys");
        assert_eq!(how_words(&locked), "Screen locked", "(a lock says why in the sentence)");

        let locked_by_hand = AuditEvent {
            subject: Some("work".into()),
            reason: Some("user".into()),
            ..event_of(AuditAction::Lock, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&locked_by_hand), "Lock work");
        assert_eq!(how_words(&locked_by_hand), "Locked by you");
        let expired = AuditEvent {
            reason: Some("expired".into()),
            ..event_of(AuditAction::Lock, AuditOutcome::Allowed)
        };
        assert_eq!(
            (activity_title(&expired), how_words(&expired)),
            ("Lock the keys".to_owned(), "Its time to stay unlocked ran out".to_owned())
        );

        assert_eq!(
            activity_title(&event_of(AuditAction::Mutate, AuditOutcome::Refused)),
            "Change the agent's keys"
        );
        let swapped = AuditEvent {
            subject: Some("chaveiro-prompt".into()),
            reason: Some("helper-changed".into()),
            ..event_of(AuditAction::Helper, AuditOutcome::Refused)
        };
        assert_eq!(
            (activity_title(&swapped), how_words(&swapped)),
            (
                "Refuse chaveiro-prompt".to_owned(),
                "The program changed since the agent started".to_owned()
            )
        );
        let traced = AuditEvent {
            reason: Some("helper-traced".into()),
            ..event_of(AuditAction::Helper, AuditOutcome::Refused)
        };
        assert_eq!(
            (activity_title(&traced), how_words(&traced)),
            ("Refuse a helper program".to_owned(), "Another program is attached to it".to_owned())
        );
        let unchecked = AuditEvent {
            reason: Some("helper-unchecked".into()),
            ..event_of(AuditAction::Helper, AuditOutcome::Refused)
        };
        assert_eq!(
            how_words(&unchecked),
            "The agent could not tell whether a program is attached to it"
        );
        let newer = AuditEvent {
            subject: Some("work".into()),
            ..event_of(AuditAction::Unknown, AuditOutcome::Unknown)
        };
        assert_eq!(activity_title(&newer), "Something newer with work");
        assert_eq!(how_words(&event_of(AuditAction::Sign, AuditOutcome::Allowed)), "");

        let edited = AuditEvent {
            subject: Some("work".into()),
            approval: Some("passphrase".into()),
            ..event_of(AuditAction::Policy, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&edited), "Edit the policy of work");
        assert_ne!(how_words(&edited), "", "(policy edit): expected the approval in words");
        let reloaded = AuditEvent {
            subject: Some("work, settings".into()),
            purpose: Some("reload: work: gate confirm → none; agent.burst 30s → 5m".into()),
            reason: Some("user-denied".into()),
            ..event_of(AuditAction::Policy, AuditOutcome::Denied)
        };
        assert_eq!(activity_title(&reloaded), "Load a configuration that loosens work, settings");
        assert_eq!(how_words(&reloaded), "You said no in the dialog");
        let settings_saved = AuditEvent {
            subject: Some("settings".into()),
            purpose: Some("settings: vault.lock_after 15m → 1h".into()),
            ..reloaded.clone()
        };
        assert_eq!(activity_title(&settings_saved), "Change the settings");
        let stale = AuditEvent {
            reason: Some("config-changed".into()),
            ..event_of(AuditAction::Policy, AuditOutcome::Refused)
        };
        assert_eq!(how_words(&stale), "The configuration changed on disk meanwhile");
        let write = |purpose: &str| AuditEvent {
            subject: Some("GitHub".into()),
            purpose: Some(purpose.into()),
            ..event_of(AuditAction::Write, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&write("create")), "Create GitHub");
        assert_eq!(activity_title(&write("edit username, password")), "Edit GitHub");
        assert_eq!(activity_title(&write("trash")), "Move GitHub to the trash");
        // A remove from a vault with no trash: the log says `delete`, and so does the line.
        assert_eq!(activity_title(&write("delete")), "Delete GitHub for good");
        assert_eq!(
            activity_title(&event_of(AuditAction::Write, AuditOutcome::Refused)),
            "Change the vault"
        );
        // A sync and a write refused for a vault source that is not approved.
        let refused = |action| AuditEvent {
            subject: Some("https://vault.example.com".into()),
            reason: Some("unapproved-source".into()),
            purpose: Some("sync refused: https://vault.example.com reads a source".into()),
            ..event_of(action, AuditOutcome::Refused)
        };
        assert_eq!(
            activity_title(&refused(AuditAction::Sync)),
            "Refuse a sync with https://vault.example.com"
        );
        assert_eq!(
            activity_title(&refused(AuditAction::Write)),
            "Refuse a write to https://vault.example.com"
        );
        let sync = AuditEvent {
            subject: Some("https://vault.example.com".into()),
            ..event_of(AuditAction::Sync, AuditOutcome::Allowed)
        };
        assert_eq!(activity_title(&sync), "Sync with https://vault.example.com");
        assert_eq!(
            activity_title(&event_of(AuditAction::Sync, AuditOutcome::Refused)),
            "Sync the vault"
        );
        assert_eq!(
            purpose_words(Some("login ana"), Some("web1.example.com")).as_deref(),
            Some("login ana at web1.example.com")
        );
        assert_eq!(
            purpose_words(None, Some("web1.example.com")).as_deref(),
            Some("web1.example.com")
        );
        assert_eq!(purpose_words(None, None), None);
    }

    #[test]
    fn quick_unlock_records_read_as_turning_it_on_or_off_and_its_unlocks_as_windows_hello() {
        let turned = |purpose: &str, outcome| AuditEvent {
            subject: Some("ana@example.com".into()),
            purpose: Some(purpose.into()),
            ..event_of(AuditAction::Policy, outcome)
        };
        let on = AuditEvent {
            approval: Some("master-password".into()),
            ..turned("quick-unlock on", AuditOutcome::Allowed)
        };
        assert_eq!(
            (activity_title(&on), how_words(&on), quick_unlock_turned(&on)),
            (
                "Turn quick unlock on".to_owned(),
                "Master password typed in the dialog".to_owned(),
                Some(true)
            ),
            "(quick unlock turned on)"
        );
        let off = turned("quick-unlock off", AuditOutcome::Allowed);
        assert_eq!(
            (activity_title(&off), quick_unlock_turned(&off)),
            ("Turn quick unlock off".to_owned(), Some(false)),
            "(quick unlock turned off)"
        );
        let denied = AuditEvent {
            reason: Some("user-denied".into()),
            ..turned("quick-unlock on", AuditOutcome::Denied)
        };
        assert_eq!(activity_title(&denied), "Turn quick unlock on", "(denied turn on)");
        // A key's policy edit, and a record of another action with the same purpose, are
        // not quick unlock.
        let edited = AuditEvent {
            subject: Some("work".into()),
            purpose: Some("gate confirm → none".into()),
            ..event_of(AuditAction::Policy, AuditOutcome::Allowed)
        };
        assert_eq!(quick_unlock_turned(&edited), None, "(policy edit of a key)");
        assert_eq!(activity_title(&edited), "Edit the policy of work");
        let other = AuditEvent {
            purpose: Some("quick-unlock on".into()),
            ..event_of(AuditAction::Write, AuditOutcome::Allowed)
        };
        assert_eq!(quick_unlock_turned(&other), None, "(a write)");

        let unlocked = AuditEvent {
            subject: Some("ana@example.com".into()),
            approval: Some("quick-unlock".into()),
            ..event_of(AuditAction::Unlock, AuditOutcome::Allowed)
        };
        // The approval names what this system's quick unlock is: Touch ID on a Mac.
        let confirmed = format!("Confirmed with {}", Mechanism::of_this_system().name());
        assert_eq!(how_words(&unlocked), confirmed);
        assert_eq!(approval_words("quick-unlock"), confirmed);
    }

    fn quick_unlock_held(enabled: bool) -> VaultQuickUnlock {
        VaultQuickUnlock {
            enabled,
            unusable: None,
            unavailable: None,
            expires_in_seconds: enabled.then_some(3 * 86_400 + 4 * 3600),
            needs_password_first: false,
            max_age_seconds: 14 * 86_400,
            login_password: false,
            key_login_password: None,
            warning: Vec::new(),
        }
    }

    #[test]
    fn the_quick_unlock_hint_says_what_a_click_does_or_why_it_does_nothing() {
        let off = quick_unlock_held(false);
        let on = quick_unlock_held(true);
        let unavailable = |held: VaultQuickUnlock| VaultQuickUnlock {
            unavailable: Some("not supported on this system yet".into()),
            ..held
        };
        let cases = [
            (
                "off, unlocked",
                off.clone(),
                true,
                "A click turns quick unlock on: the vault then unlocks with Windows Hello. The \
                 agent's dialog asks for the master password.",
            ),
            ("off, locked", off.clone(), false, "Unlock the vault to turn quick unlock on."),
            (
                "off, unavailable",
                unavailable(off),
                true,
                "Quick unlock cannot be turned on here: not supported on this system yet.",
            ),
            (
                "on",
                on.clone(),
                false,
                "The vault unlocks with Windows Hello until quick unlock turns off in 3d 4h. A \
                 click turns quick unlock off.",
            ),
            (
                "on, unavailable",
                unavailable(on.clone()),
                true,
                "Windows Hello cannot run here: not supported on this system yet. A click turns \
                 quick unlock off.",
            ),
            (
                "on, unusable in house form",
                VaultQuickUnlock {
                    unusable: Some(
                        "(quick unlock): expected the password typed within 14 days | received: \
                         typed 15 days ago."
                            .into(),
                    ),
                    expires_in_seconds: None,
                    ..on.clone()
                },
                false,
                "Windows Hello will not unlock the vault: typed 15 days ago. The next unlock \
                 takes the master password. A click turns quick unlock off.",
            ),
            (
                "on, after a restart",
                VaultQuickUnlock { needs_password_first: true, ..on.clone() },
                false,
                "The agent restarted: the master password unlocks the vault once, then Windows \
                 Hello does. A click turns quick unlock off.",
            ),
            (
                "on, no expiry said",
                VaultQuickUnlock { expires_in_seconds: None, ..on },
                true,
                "The vault unlocks with Windows Hello. A click turns quick unlock off.",
            ),
        ];
        // The sentences name what this system opens the vault with: Touch ID on a Mac.
        let mechanism = Mechanism::of_this_system().name();
        for (what, held, unlocked, expected) in cases {
            assert_eq!(
                quick_unlock_words(&held, unlocked),
                expected.replace("Windows Hello", mechanism),
                "(quick unlock hint, {what}): expected the sentence for that state"
            );
        }
    }

    #[test]
    fn the_quick_unlock_hint_says_when_the_key_and_the_login_password_setting_differ() {
        let on = quick_unlock_held(true);
        let plain = quick_unlock_words(&on, true);
        let same = |login_password, key| VaultQuickUnlock {
            login_password,
            key_login_password: key,
            ..on.clone()
        };
        // A key made as the setting says, or one whose variant is not known, adds nothing.
        for (login_password, key) in [(false, None), (false, Some(false)), (true, Some(true))] {
            assert_eq!(quick_unlock_words(&same(login_password, key), true), plain);
        }
        let looser = quick_unlock_words(&same(false, Some(true)), true);
        assert_eq!(
            looser,
            format!(
                "{plain} The key in use still opens with the Mac's login password, though the \
                 setting is off. Turn quick unlock off and on again to make a new key."
            ),
            "(key takes the login password, setting off): expected the warning about the key"
        );
        let stricter = quick_unlock_words(&same(true, Some(false)), true);
        assert_eq!(
            stricter,
            format!(
                "{plain} The setting asks for the Mac's login password, but the key in use opens \
                 with fingerprints only. Turn quick unlock off and on again to make a new key."
            ),
            "(setting on, key fingerprints only): expected the note about the key"
        );
    }

    /// Runs `work` in Brazilian Portuguese, for the tests of the translated wording.
    fn in_portuguese<R>(work: impl FnOnce() -> R) -> R {
        chaveiro_i18n::with_language(chaveiro_i18n::Language::BrazilianPortuguese, work)
    }

    #[test]
    fn times_and_key_states_read_in_portuguese_with_its_unit_names() {
        in_portuguese(|| {
            assert_eq!(human_duration(45), "45s");
            assert_eq!(human_duration(720), "12 min");
            assert_eq!(human_duration(11_520), "3h 12 min");
            assert_eq!(human_duration(187_200), "2d 4h");
            assert_eq!(synced_words(5), "sincronizado agora há pouco");
            assert_eq!(synced_words(300), "sincronizado há 5 min");
            assert_eq!(ago_words(7_200).as_deref(), Some("há 2h"));
            assert_eq!(ago_words(30).as_deref(), Some("agora há pouco"));
            let key = sample_key();
            assert_eq!(
                key_state_words(&SshKey {
                    state: SshKeyState::Unlocked { remaining_seconds: Some(28_740) },
                    ..sample_key()
                }),
                "Desbloqueada · restam 7h 59 min"
            );
            assert_eq!(key_origin_words(&key), "ED25519 · arquivo de chave");
            assert_eq!(
                key_origin_words(&SshKey { source: SshKeySource::SecurityKey, ..sample_key() }),
                "ED25519 · chave de segurança"
            );
            assert_eq!(
                policy_words(&key, &[]),
                "Um clique por uso · mantida desbloqueada por 8h · bloqueia em caso de bloqueio de \
                 tela"
            );
            let mut anywhere = sample_key();
            let rules = ["local", "wsl", "container", "unknown", "forwarded:*.example.com"];
            anywhere.policy.origins = rules.map(str::to_owned).to_vec();
            assert_eq!(
                origins_words(&anywhere),
                "este computador, WSL, contêineres, clientes que não informam, encaminhado de \
                 *.example.com"
            );
            assert_eq!(
                certificate_words(
                    &certified(SshKeyCertificateState::Expired, &[], 0, Some(NOW - 7_200)),
                    NOW
                )
                .map(|(line, _)| line)
                .as_deref(),
                Some("Certificado · qualquer usuário · expirou há 2h, não oferecido")
            );
        });
    }

    #[test]
    fn refusals_and_write_failures_read_in_portuguese_and_keep_the_agents_own_sentence() {
        in_portuguese(|| {
            assert_eq!(
                refusal_words("desbloquear", &DaemonError::NotRunning { endpoint: "e".into() }),
                "Não foi possível desbloquear: o agente não está em execução."
            );
            let with_reason = DaemonError::Refused(
                ControlError::new(ErrorCode::NotApproved, "x").with_reason("timeout"),
            );
            assert_eq!(
                refusal_words("mostrar", &with_reason),
                "Não foi possível mostrar: o diálogo expirou."
            );
            // The agent's sentence is not ours to translate: it passes through.
            assert_eq!(
                refusal_words("sincronizar", &DaemonError::Failed("offline".into())),
                "Não foi possível sincronizar: offline"
            );
            let (tone, text) = write_failure_words(
                WriteKind::Save,
                &refused(ErrorCode::VaultLocked, Some("vault-locked")),
            );
            assert_eq!(tone, Tone::Caution);
            assert_eq!(
                text,
                "Não salvo: o cofre está bloqueado. Desbloqueie-o antes de salvar novamente."
            );
            let (_, denied) = write_failure_words(
                WriteKind::NewKey,
                &refused(ErrorCode::NotApproved, Some("user-denied")),
            );
            assert_eq!(denied, "Não criada: negado no diálogo.");
        });
    }

    #[test]
    fn records_read_in_portuguese_as_a_title_and_how_it_went() {
        in_portuguese(|| {
            let signed = AuditEvent {
                subject: Some("infra".into()),
                approval: Some("confirm".into()),
                ..event_of(AuditAction::Sign, AuditOutcome::Allowed)
            };
            assert_eq!(activity_title(&signed), "Assinar com infra");
            assert_eq!(how_words(&signed), "Aprovado no diálogo");
            let revealed = AuditEvent {
                subject: Some("GitHub".into()),
                purpose: Some("totp".into()),
                ..event_of(AuditAction::Reveal, AuditOutcome::Allowed)
            };
            assert_eq!(activity_title(&revealed), "Código de uso único de GitHub");
            let given = AuditEvent { program: Some("/usr/bin/gh".into()), ..revealed.clone() };
            assert!(
                activity_title(&given).ends_with("/usr/bin/gh"),
                "received: {}",
                activity_title(&given)
            );
            assert_eq!(
                origin_words("forwarded:bastion.example.com"),
                "Encaminhado de bastion.example.com"
            );
            assert_eq!(field_words("password"), "Senha");
            assert_eq!(reason_words("screen-lock"), "Tela bloqueada");
            // A word the window does not know passes through in every language.
            assert_eq!(reason_words("from-the-future"), "from-the-future");
        });
    }

    #[test]
    fn a_reason_reads_by_the_action_it_explains() {
        use AuditAction::{Lock, Logout, Unlock};
        use AuditOutcome::{Allowed, Failed};
        for (action, outcome, reason, english, portuguese) in [
            (Lock, Allowed, "user", "Locked by you", "Bloqueada por você"),
            (Logout, Allowed, "user", "You logged out", "Você saiu da conta"),
            (
                Lock,
                Allowed,
                "expired",
                "Its time to stay unlocked ran out",
                "O tempo de desbloqueio acabou",
            ),
            (
                Unlock,
                Failed,
                "expired",
                "The master password was typed too long ago for quick unlock",
                "A senha mestra foi digitada há tempo demais para o desbloqueio rápido",
            ),
        ] {
            let event = AuditEvent { reason: Some(reason.into()), ..event_of(action, outcome) };
            assert_eq!(how_words(&event), english, "({action:?}, {reason})");
            assert_eq!(in_portuguese(|| how_words(&event)), portuguese, "({action:?}, {reason})");
        }
    }

    #[test]
    fn a_container_origin_and_a_refused_helper_read_in_portuguese() {
        in_portuguese(|| {
            for (origin, expected) in [
                ("container", "Contêiner"),
                ("container:docker-3f2a9c1d4e5b", "Contêiner docker-3f2a9c1d4e5b"),
                ("container:unreadable", "Contêiner, namespaces ilegíveis"),
                // Not translated: what the window does not know is shown as written.
                ("container:", "container:"),
            ] {
                assert_eq!(origin_words(origin), expected, "(origin {origin})");
            }
            let swapped = AuditEvent {
                subject: Some("chaveiro-prompt".into()),
                ..event_of(AuditAction::Helper, AuditOutcome::Refused)
            };
            assert_eq!(activity_title(&swapped), "Recusar chaveiro-prompt");
            assert_eq!(
                activity_title(&event_of(AuditAction::Helper, AuditOutcome::Refused)),
                "Recusar um programa auxiliar"
            );
        });
    }

    #[test]
    fn every_reason_and_approval_has_a_portuguese_wording_that_differs_from_english() {
        let reasons = [
            "origin-not-allowed",
            "user-denied",
            "recently-denied",
            "timeout",
            "cancelled",
            "too-many-attempts",
            "secret-required",
            "no-prompter",
            "prompter-failed",
            "unavailable",
            "sha1-refused",
            "unknown-key",
            "unsupported-key-type",
            "corrupt-key",
            "key-changed",
            "key-unavailable",
            "sign-failed",
            "device-missing",
            "device-refused",
            "device-timeout",
            "device-failed",
            "not-ssh-data",
            "on-device",
            "agent-is-read-only",
            "ssh-private-key",
            "unknown-item",
            "ambiguous-item",
            "unreadable-item",
            "unknown-field",
            "field-absent",
            "not-asked",
            "vault-key",
            "unprotected",
            "retains-nothing",
            "gui-only",
            "screen-lock",
            "suspend",
            "idle",
            "logout",
            "user",
            "expired",
            "agent-stopped",
            "helper-changed",
            "helper-traced",
            "helper-unchecked",
            "config-changed",
            "beyond-item",
            "invalid-policy",
            "config-unreadable",
            "config-unwritable",
            "sources-unapproved",
        ];
        for reason in reasons {
            assert_ne!(
                in_portuguese(|| reason_words(reason)),
                reason_words(reason),
                "(reason {reason}): expected a Portuguese wording | received: the English one"
            );
        }
        for approval in [
            "none",
            "confirm",
            "passphrase",
            "master-password",
            "master-password+code",
            "burst",
            "window",
            "quick-unlock",
        ] {
            assert_ne!(
                in_portuguese(|| approval_words(approval)),
                approval_words(approval),
                "(approval {approval}): expected a Portuguese wording | received: the English one"
            );
        }
    }

    #[test]
    fn a_plain_reason_drops_the_house_form_and_the_full_stop() {
        assert_eq!(plain_reason("(x): expected y | received: z."), "z");
        assert_eq!(
            plain_reason("no Windows Hello on this device"),
            "no Windows Hello on this device"
        );
    }
}
