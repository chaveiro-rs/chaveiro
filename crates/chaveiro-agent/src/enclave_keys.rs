// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `ssh-enclave-create`, and the Secure Enclave half of `ssh-tpm-delete`: makes keys
//! in this Mac's Secure Enclave and removes their entries.
//!
//! As a policy edit, the daemon does all of it: it asks in its own dialog, never in a
//! client's terminal and never on the window's say-so, makes the key, and writes the entry
//! into the configuration file it loaded, keeping the file's comments and layout. The entry
//! holds the wrapped blob that gives the key back to this Mac's chip and the public key, no
//! secret.
//!
//! Unlike a TPM key, nothing is stored in the enclave under a name: the blob is the key. A
//! request that fails after the key is made leaves nothing behind to clean up, and removing
//! the entry is what removes the key.

use std::sync::PoisonError;

use chaveiro_core::audit::AuditOutcome;
use chaveiro_core::config::{Config, KeySource};
use chaveiro_core::config_edit::{add_enclave_entry, remove_entry};
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_platform::enclave_key::{EnclaveAccess, EnclaveFailure};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ErrorCode, Response, SshEnclaveAccess, SshKey};
use chaveiro_ssh::agent::Judgement;
use chaveiro_ssh::enclave::create_enclave_key;
use chaveiro_ssh::key::PublicKeyInfo;

use crate::control::{Caller, ssh_key};
use crate::daemon::DaemonState;
use crate::policy_edit::{EditLimits, Refused, read, rewrite_refused};
use crate::tpm_keys::{Attempt, ask_in_dialog, load_written, not_approved, record};

/// The type a dialog shows for the key about to be made.
const NEW_KEY_ALGORITHM: &str = "ECDSA P-256";

/// Answers `ssh-enclave-create`: makes the key and serves it as `name`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    access: SshEnclaveAccess,
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let mut attempt = Attempt::default();
    let result = make(state, caller, name, access, &mut attempt);
    record(state, caller, name, &attempt, result.as_ref().err());
    match result {
        Ok(key) => Response::SshEnclaveCreated { key: Box::new(key), access },
        Err(refused) => Response::Error(refused.error),
    }
}

/// Answers `ssh-tpm-delete` for a Secure Enclave entry: removes the entry, and with it the
/// only wrapped copy of the key.
pub(crate) fn delete(state: &DaemonState, caller: &Caller<'_>, name: &str) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let mut attempt = Attempt::default();
    let result = remove(state, caller, name, &mut attempt);
    record(state, caller, name, &attempt, result.as_ref().err());
    match result {
        Ok(fingerprint) => Response::SshEnclaveDeleted { name: name.to_owned(), fingerprint },
        Err(refused) => Response::Error(refused.error),
    }
}

/// What each signature asks, as the platform's enclave takes it.
fn platform_access(access: SshEnclaveAccess) -> EnclaveAccess {
    match access {
        SshEnclaveAccess::Presence => EnclaveAccess::UserPresence,
        SshEnclaveAccess::Biometry => EnclaveAccess::BiometryCurrentSet,
    }
}

/// What each signature asks, as the dialog words it.
fn dialog_access(access: SshEnclaveAccess) -> prompt::EnclaveAccess {
    match access {
        SshEnclaveAccess::Presence => prompt::EnclaveAccess::Presence,
        SshEnclaveAccess::Biometry => prompt::EnclaveAccess::Biometry,
    }
}

fn make(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    access: SshEnclaveAccess,
    attempt: &mut Attempt,
) -> Result<SshKey, Refused> {
    let file = ConfigFile::new(&state.options.config_file);
    let path = file.path().display().to_string();
    let before = read(&file)?;
    if before != state.config_text() {
        return Err(Refused::config_changed(&path));
    }
    if state.file_is_held_back() {
        return Err(Refused::file_not_approved(&path));
    }
    let text = before.clone().unwrap_or_default();
    // A dry run with stand-ins before anybody is asked: a name the file cannot take, or one
    // an entry has, is refused without a dialog.
    add_enclave_entry(&text, name, "AAAA", "ecdsa-sha2-nistp256 AAAA").map_err(rewrite_refused)?;
    // A system with no Secure Enclave is refused before the question as well.
    let enclave = state.enclave().map_err(|failure| refused_by_enclave(&failure))?;

    let subject = prompt::Subject::SshKey {
        name: name.to_owned(),
        fingerprint: String::new(),
        algorithm: NEW_KEY_ALGORITHM.to_owned(),
        source: prompt::KeySource::SecureEnclave,
    };
    let outcome = ask_in_dialog(
        state,
        caller,
        &subject,
        prompt::Ask::Confirm,
        prompt::Action::CreateEnclaveKey { access: dialog_access(access) },
        &mut |_| Judgement::Accept,
    );
    not_approved("enclave", name, "create", outcome, attempt)?;

    let created = create_enclave_key(&*enclave, platform_access(access))
        .map_err(|failure| refused_by_enclave(&failure))?;
    attempt.fingerprint = Some(created.public.fingerprint.clone());
    attempt.purpose = Some(format!("created the Secure Enclave key {name} ({})", access.as_str()));

    let line = created.public.authorized_keys_line(name).map_err(|error| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::Failed,
            "enclave-key-refused",
            format!(
                "(Secure Enclave key {name}): expected a public key that encodes | received: {error}"
            ),
        )
    })?;
    let written = add_enclave_entry(&text, name, &created.blob, &line).map_err(rewrite_refused)?;
    // The dialog may have stayed open a while: the file is checked again just before it is
    // replaced. The key made is not stored anywhere else, so it is lost with a refusal.
    if read(&file)? != before {
        return Err(Refused::config_changed(&path));
    }
    file.replace(&written).map_err(|error| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::Failed,
            "config-unwritable",
            format!("({path}): expected the configuration written | received: {error}"),
        )
    })?;
    load_written(state, &path, &written)?;
    let fingerprint = created.public.fingerprint;
    state
        .agent
        .statuses()
        .iter()
        .find(|served| served.public.fingerprint == fingerprint)
        .map(|served| ssh_key(served, EditLimits::of(state).for_key(served)))
        .ok_or_else(|| {
            Refused::new(
                AuditOutcome::Failed,
                ErrorCode::Failed,
                "key-gone",
                format!(
                    "({fingerprint}): expected the key served after it was made | received: not \
                     served; see `chaveiro status`"
                ),
            )
        })
}

/// Removes the entry of the Secure Enclave key served as `name`; gives its fingerprint.
fn remove(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    attempt: &mut Attempt,
) -> Result<String, Refused> {
    let file = ConfigFile::new(&state.options.config_file);
    let path = file.path().display().to_string();
    let before = read(&file)?;
    if before != state.config_text() {
        return Err(Refused::config_changed(&path));
    }
    if state.file_is_held_back() {
        return Err(Refused::file_not_approved(&path));
    }
    let text = before.clone().unwrap_or_default();
    // The entry itself says which key it is, so an entry whose key the agent cannot serve
    // any more, on another Mac for one, can be removed too.
    let config: Config = text.parse().map_err(|errors| {
        rewrite_refused(chaveiro_core::config_edit::PolicyEditError::InvalidBefore(errors))
    })?;
    let Some(KeySource::SecureEnclave { public_key, .. }) =
        config.keys.iter().find(|entry| entry.name == name).map(|entry| entry.source.clone())
    else {
        return Err(Refused::new(
            AuditOutcome::Refused,
            ErrorCode::UnknownKey,
            "unknown-key",
            format!(
                "(key): expected the name of a Secure Enclave key | received: {name:?}; \
                 `chaveiro ssh keys` lists the keys and where each lives"
            ),
        ));
    };
    let public = PublicKeyInfo::from_openssh_line(&public_key).map_err(|error| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::InvalidConfiguration,
            "invalid-public-key",
            format!("(keys.{name}.public_key): expected a public key line | received: {error}"),
        )
    })?;
    attempt.fingerprint = Some(public.fingerprint.clone());
    let without = remove_entry(&text, name).map_err(rewrite_refused)?;

    let subject = prompt::Subject::SshKey {
        name: name.to_owned(),
        fingerprint: public.fingerprint.clone(),
        algorithm: public.algorithm.clone(),
        source: prompt::KeySource::SecureEnclave,
    };
    let outcome = ask_in_dialog(
        state,
        caller,
        &subject,
        prompt::Ask::Confirm,
        prompt::Action::DeleteEnclaveKey,
        &mut |_| Judgement::Accept,
    );
    not_approved("enclave", name, "delete", outcome, attempt)?;
    attempt.purpose = Some(format!("removed the entry of the Secure Enclave key {name}"));

    if read(&file)? != before {
        return Err(Refused::config_changed(&path));
    }
    file.replace(&without).map_err(|error| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::Failed,
            "config-unwritable",
            format!("({path}): expected the entry removed | received: {error}"),
        )
    })?;
    load_written(state, &path, &without)?;
    Ok(public.fingerprint)
}

/// What an enclave that could not do it comes to for the client and the log.
fn refused_by_enclave(failure: &EnclaveFailure) -> Refused {
    let (outcome, reason) = match failure {
        EnclaveFailure::NoEnclave(_) => (AuditOutcome::Refused, "no-enclave"),
        EnclaveFailure::Cancelled(_) | EnclaveFailure::NotAuthenticated(_) => {
            (AuditOutcome::Refused, "enclave-refused")
        }
        EnclaveFailure::BlobRejected(_) => (AuditOutcome::Failed, "enclave-key-refused"),
        EnclaveFailure::Failed(_) => (AuditOutcome::Failed, "enclave-failed"),
    };
    Refused::new(outcome, ErrorCode::Failed, reason, failure.to_string())
}

#[cfg(test)]
mod tests;
