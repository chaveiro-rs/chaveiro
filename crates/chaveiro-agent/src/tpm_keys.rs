// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `ssh-tpm-create` and `ssh-tpm-delete`: makes and deletes keys in the TPM.
//!
//! As a policy edit, the daemon does all of it: it asks in its own dialog, never in a
//! client's terminal and never on the window's say-so, does the work in the TPM, and writes
//! the entry into the configuration file it loaded, keeping the file's comments and layout.
//! The entry holds the provider's name for the key and the public key, no secret.
//!
//! The PIN of a new key is typed in the dialog, twice. It never crosses the control channel
//! and the command line never sees it.

use std::sync::PoisonError;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::config::{Config, KeySource};
use chaveiro_core::config_edit::{add_tpm_entry, remove_entry};
use chaveiro_core::engine::Prompter;
use chaveiro_platform::tpm::{TpmFailure, TpmKeyStore};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Response, SshKey};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use chaveiro_ssh::key::PublicKeyInfo;
use chaveiro_ssh::tpm::{create_tpm_key, public_key_of_point, tpm_key_name};
use zeroize::Zeroizing;

use crate::control::Caller;
use crate::daemon::DaemonState;
use crate::policy_edit::{
    LoadedFile, Refused, listed_public_key, load_written, no_device_key, rewrite_refused,
    served_after,
};
use crate::vault::commands::{audit_outcome_of, not_answered, vault_event};

/// The fewest characters of a new PIN. With the 32 guesses and one more every 10 minutes
/// that TPMs usually allow, trying every 4-digit PIN takes about 70 days and every 6-digit
/// one about 19 years. `docs/security.md` says so, and
/// [`prompt::Rejection::PinTooShort`] names the number.
pub(crate) const MIN_NEW_PIN_CHARS: usize = 6;

/// The type a dialog shows for the key about to be made.
const NEW_KEY_ALGORITHM: &str = "ECDSA P-256";

/// What a request came to so far, for its audit record.
#[derive(Debug, Default)]
pub(crate) struct Attempt {
    /// The key's fingerprint, once it is known.
    pub(crate) fingerprint: Option<String>,
    /// What was done, once it was.
    pub(crate) purpose: Option<String>,
    /// True for a retry refused during a pause after its first: it leaves no record.
    pub(crate) unrecorded: bool,
}

/// Answers `ssh-tpm-create`: makes the key and serves it as `name`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    wants_pin: bool,
) -> Response {
    recorded(
        state,
        caller,
        name,
        |attempt| make(state, caller, name, wants_pin, attempt),
        |key| Response::SshTpmCreated { key: Box::new(key), pin: wants_pin },
    )
}

/// Answers `ssh-tpm-delete`: deletes the key from the TPM and its entry from the file.
///
/// The request is the one `ssh rm` sends for every key a device holds an entry for, so an
/// entry of a Secure Enclave key goes to [`crate::enclave_keys::delete`], which removes the
/// entry alone: there is no key in the enclave to delete, only the blob in the entry.
pub(crate) fn delete(state: &DaemonState, caller: &Caller<'_>, name: &str) -> Response {
    match configured_source(state, name) {
        Some(KeySource::SecureEnclave { .. }) => {
            return crate::enclave_keys::delete(state, caller, name);
        }
        Some(KeySource::File { path, .. } | KeySource::SecurityKey { path, .. }) => {
            return crate::file_keys::remove(state, caller, name, &path);
        }
        _ => {}
    }
    recorded(
        state,
        caller,
        name,
        |attempt| remove(state, caller, name, attempt),
        |(fingerprint, kept_key_name)| Response::SshTpmDeleted {
            name: name.to_owned(),
            fingerprint,
            kept_key_name,
        },
    )
}

/// Where the key of the entry `name` of the configuration in effect is kept.
fn configured_source(state: &DaemonState, name: &str) -> Option<KeySource> {
    let config = state.config_text()?.parse::<Config>().ok()?;
    config.keys.into_iter().find(|entry| entry.name == name).map(|entry| entry.source)
}

/// Runs `edit`, which adds or removes the entry `name`, while no other edit or reload runs,
/// records it once whatever its outcome, and answers with `done` when it went through.
pub(crate) fn recorded<T>(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    edit: impl FnOnce(&mut Attempt) -> Result<T, Refused>,
    done: impl FnOnce(T) -> Response,
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let mut attempt = Attempt::default();
    let result = edit(&mut attempt);
    record(state, caller, name, &attempt, result.as_ref().err());
    match result {
        Ok(edited) => done(edited),
        Err(refused) => Response::Error(refused.error),
    }
}

/// Writes the audit record of a request, whatever its outcome.
fn record(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    attempt: &Attempt,
    refused: Option<&Refused>,
) {
    if attempt.unrecorded {
        return;
    }
    let (outcome, reason) = match refused {
        None => (AuditOutcome::Allowed, None),
        Some(refused) => (refused.outcome, refused.error.reason.clone()),
    };
    state.audit.record(AuditEvent {
        subject_id: attempt.fingerprint.clone(),
        purpose: attempt.purpose.clone(),
        approval: (outcome == AuditOutcome::Allowed).then(|| "confirm".to_owned()),
        reason,
        ..vault_event(AuditAction::Policy, outcome, name, caller)
    });
}

/// The name this account's keys carry in the provider (on Linux, in the key directory).
fn account_name() -> String {
    std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_else(|_| "user".into())
}

fn make(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    wants_pin: bool,
    attempt: &mut Attempt,
) -> Result<SshKey, Refused> {
    let key_name = tpm_key_name(&account_name(), name);
    let loaded = LoadedFile::of(state)?;
    let text = loaded.text();
    // A dry run with a stand-in for the public key, before anybody is asked: a name the file
    // cannot take, or one an entry has, is refused without a dialog.
    add_tpm_entry(text, name, &key_name, "ecdsa-sha2-nistp256 AAAA").map_err(rewrite_refused)?;
    let tpm = state.tpm().map_err(|failure| refused_by_tpm(&failure))?;
    // Asked before the dialog, so that a machine without a TPM, and a provider key that is
    // already there under this name, are refused without a question: only a key that is not
    // there is the way on.
    match tpm.open_key(&key_name) {
        Err(TpmFailure::KeyMissing) => {}
        Ok(_) => return Err(refused_by_tpm(&TpmFailure::KeyExists)),
        Err(failure) => return Err(refused_by_tpm(&failure)),
    }

    let subject = prompt::Subject::SshKey {
        name: name.to_owned(),
        fingerprint: String::new(),
        algorithm: NEW_KEY_ALGORITHM.to_owned(),
        source: prompt::KeySource::Tpm,
    };
    let ask = if wants_pin { prompt::Ask::Pin } else { prompt::Ask::Confirm };
    let mut first_pin: Option<Zeroizing<String>> = None;
    let outcome = ask_in_dialog(
        state,
        caller,
        &subject,
        ask,
        prompt::Action::CreateTpmKey { pin: wants_pin, confirming_pin: false },
        &mut |response| {
            let pin = response.secret.as_ref().map_or("", prompt::Secret::expose);
            // Refused before the TPM is asked. A key that exists keeps the PIN it has.
            if wants_pin && pin.chars().count() < MIN_NEW_PIN_CHARS {
                return Judgement::Wrong(prompt::Rejection::PinTooShort.into());
            }
            first_pin = wants_pin.then(|| Zeroizing::new(pin.to_owned()));
            Judgement::Accept
        },
    );
    not_approved("tpm", name, "create", outcome, attempt)?;
    if wants_pin {
        // The PIN cannot be read back from the TPM: a typo would leave a key nobody can
        // use, so it is typed twice.
        let wanted = first_pin.clone().unwrap_or_default();
        let outcome = ask_in_dialog(
            state,
            caller,
            &subject,
            prompt::Ask::Pin,
            prompt::Action::CreateTpmKey { pin: true, confirming_pin: true },
            &mut |response| {
                let again = response.secret.as_ref().map_or("", prompt::Secret::expose);
                if again == wanted.as_str() {
                    Judgement::Accept
                } else {
                    Judgement::Wrong(prompt::Rejection::PinsDiffer.into())
                }
            },
        );
        not_approved("tpm", name, "create", outcome, attempt)?;
    }

    let created = create_tpm_key(&*tpm, &key_name, first_pin.as_ref().map(|pin| pin.as_str()))
        .map_err(|failure| refused_by_tpm(&failure))?;
    attempt.fingerprint = Some(created.public.fingerprint.clone());
    attempt.purpose = Some(format!("created the TPM key {key_name}"));
    // From here a refusal leaves a key in the TPM that nothing lists: it goes again.
    let undo = |mut refused: Refused| {
        match tpm.delete_key(&key_name) {
            Ok(()) | Err(TpmFailure::KeyMissing) => {}
            Err(failure) => refused.error.message.push_str(&format!(
                "\nThe key {key_name}, made for this entry, could not be deleted again: {failure}. \
                 It stays in the TPM with no entry, and its name is taken."
            )),
        }
        refused
    };

    let line = created.public.authorized_keys_line(name).map_err(|error| {
        undo(Refused::new(
            AuditOutcome::Failed,
            ErrorCode::Failed,
            "tpm-key-refused",
            format!("(TPM key {key_name}): expected a public key that encodes | received: {error}"),
        ))
    })?;
    let written = add_tpm_entry(text, name, &key_name, &line)
        .map_err(|error| undo(rewrite_refused(error)))?;
    loaded.replace(&written, "the configuration written").map_err(&undo)?;
    load_written(state, &loaded.path, &written, Some((name, &created.public.fingerprint)))?;
    served_after(state, &created.public.fingerprint, "it was made")
}

/// Deletes the TPM key served as `name` and its entry; gives its fingerprint, and the TPM's
/// name for a key of another identity that was left in the TPM, when there was one.
fn remove(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    attempt: &mut Attempt,
) -> Result<(String, Option<String>), Refused> {
    let loaded = LoadedFile::of(state)?;
    let (path, text) = (loaded.path.as_str(), loaded.text());
    // The entry itself says which key it is, so an entry whose key the agent cannot serve
    // any more can be deleted too.
    let Some(KeySource::Tpm { key_name, public_key, .. }) = loaded
        .config()?
        .keys
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.source.clone())
    else {
        return Err(no_device_key("TPM", name));
    };
    let public = listed_public_key(name, &public_key)?;
    attempt.fingerprint = Some(public.fingerprint.clone());
    let without = remove_entry(text, name).map_err(rewrite_refused)?;
    let tpm = state.tpm().map_err(|failure| refused_by_tpm(&failure))?;
    // A machine without a TPM is refused before the question; a key already gone is not
    // an obstacle, as its entry can still be removed. A key of that name that is not the
    // one the entry lists is not the entry's to delete: nothing can make it again.
    let holding = what_the_tpm_holds(&*tpm, &key_name, &public)?;
    let key_stays = holding == Holding::AnotherKey;

    let subject = prompt::Subject::SshKey {
        name: name.to_owned(),
        fingerprint: public.fingerprint.clone(),
        algorithm: public.algorithm.clone(),
        source: prompt::KeySource::Tpm,
    };
    let outcome = ask_in_dialog(
        state,
        caller,
        &subject,
        prompt::Ask::Confirm,
        prompt::Action::DeleteTpmKey { key_stays },
        &mut |_| Judgement::Accept,
    );
    not_approved("tpm", name, "delete", outcome, attempt)?;
    attempt.purpose = Some(if key_stays {
        format!(
            "removed the entry of the TPM key {key_name}; the TPM's key of that name is another and stays"
        )
    } else {
        format!("deleted the TPM key {key_name}")
    });

    // The dialog may have stayed open a while: what the TPM holds is read again, and a key
    // that is no longer the one that was approved for deletion is left alone.
    if what_the_tpm_holds(&*tpm, &key_name, &public)? != holding {
        return Err(Refused::new(
            AuditOutcome::Refused,
            ErrorCode::Failed,
            "tpm-key-changed",
            format!(
                "(TPM key {key_name}): expected the key the dialog showed | received: another \
                 since; nothing was deleted, run the command again"
            ),
        ));
    }
    // The TPM first: a key it still holds with no entry would be stranded, while an entry
    // with no key is only a line the user can remove.
    if !key_stays {
        match tpm.delete_key(&key_name) {
            Ok(()) | Err(TpmFailure::KeyMissing) => {}
            Err(failure) => return Err(refused_by_tpm(&failure)),
        }
    }
    if !loaded.is_unchanged()? {
        return Err(config_changed_after_delete(path, &key_name));
    }
    loaded.file.replace(&without).map_err(|error| {
        let of_the_key = if key_stays {
            format!("the key {key_name} stays in the TPM")
        } else {
            format!("the key {key_name} is deleted from the TPM")
        };
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::Failed,
            "config-unwritable",
            format!(
                "({path}): expected the entry removed | received: {error}; {of_the_key}, so \
                 remove [keys.{name}] from the file"
            ),
        )
    })?;
    load_written(state, path, &without, None)?;
    Ok((public.fingerprint, key_stays.then_some(key_name)))
}

/// What the TPM holds under a provider key name, compared with the key an entry lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holding {
    /// The key the entry lists.
    TheListedKey,
    /// A key that is not the one the entry lists: it was made again under the name, or
    /// another entry's key was copied here. It is not this entry's to delete.
    AnotherKey,
    /// No key of that name.
    Nothing,
}

/// Reads what the TPM holds under `key_name` and whether it is the key `listed`.
///
/// # Errors
///
/// A TPM that cannot be asked, as for any request: without one nothing can be told apart.
fn what_the_tpm_holds(
    tpm: &dyn TpmKeyStore,
    key_name: &str,
    listed: &PublicKeyInfo,
) -> Result<Holding, Refused> {
    match tpm.open_key(key_name) {
        Err(TpmFailure::KeyMissing) => Ok(Holding::Nothing),
        Err(failure) => Err(refused_by_tpm(&failure)),
        // A point that is no P-256 key is another key as well.
        Ok(description) => Ok(match public_key_of_point(&description.public_point) {
            Ok(held) if held.blob == listed.blob => Holding::TheListedKey,
            _ => Holding::AnotherKey,
        }),
    }
}

/// The file was edited while the dialog was open, after the key was already gone.
fn config_changed_after_delete(path: &str, key_name: &str) -> Refused {
    Refused::new(
        AuditOutcome::Failed,
        ErrorCode::Failed,
        "config-changed",
        format!(
            "({path}): expected the configuration the agent loaded | received: a file edited \
             since; the key {key_name} is deleted from the TPM, so remove its entry from the \
             file and run `chaveiro reload`"
        ),
    )
}

/// Asks in the daemon's dialog only: a device key is made and deleted there or not at all.
pub(crate) fn ask_in_dialog(
    state: &DaemonState,
    caller: &Caller<'_>,
    subject: &prompt::Subject,
    ask: prompt::Ask,
    action: prompt::Action,
    judge: &mut dyn FnMut(&prompt::PromptResponse) -> Judgement,
) -> QuestionOutcome {
    let question = caller.question(ask, subject.clone(), action, None, None);
    state.agent.ask_question(question, None, caller.hung_up, judge)
}

/// `Ok` for an accepted answer; otherwise the refusal that answers the request. `device` and
/// `what` word the request in its message: `tpm` or `enclave`, then `create` or `delete`.
pub(crate) fn not_approved(
    device: &str,
    name: &str,
    what: &str,
    outcome: QuestionOutcome,
    attempt: &mut Attempt,
) -> Result<(), Refused> {
    if matches!(outcome, QuestionOutcome::Accepted) {
        return Ok(());
    }
    attempt.unrecorded = !outcome.is_worth_recording();
    Err(Refused {
        outcome: audit_outcome_of(&outcome),
        error: not_answered(
            &format!("ssh {device} {what} {name:?}"),
            "an approval",
            outcome,
            Prompter::Graphical,
        ),
    })
}

/// What a TPM that could not do it comes to for the client and the log.
fn refused_by_tpm(failure: &TpmFailure) -> Refused {
    let (outcome, reason) = match failure {
        TpmFailure::NoTpm(_) => (AuditOutcome::Refused, "no-tpm"),
        TpmFailure::KeyExists => (AuditOutcome::Refused, "tpm-key-exists"),
        TpmFailure::KeyMissing => (AuditOutcome::Failed, "tpm-key-missing"),
        TpmFailure::Malformed(_) => (AuditOutcome::Failed, "tpm-key-refused"),
        _ => (AuditOutcome::Failed, "tpm-failed"),
    };
    Refused::new(outcome, ErrorCode::Failed, reason, failure.to_string())
}

#[cfg(test)]
mod tests;
