// SPDX-License-Identifier: GPL-3.0-or-later

//! What the daemon says of itself and of the keys it serves, in the words of the protocol.

use std::path::PathBuf;
use std::sync::Arc;

use chaveiro_core::display_text::without_disguises;
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::policy::{KeyPolicy, PromptMode, format_sign_session};
use chaveiro_core::sign_session::SessionInForce;
use chaveiro_core::timestamp::{rfc3339_utc, utc_time_words};
use chaveiro_platform::machine_settings::read_machine_settings;
use chaveiro_proto::{
    ControlError, DaemonStatus, ErrorCode, Problem, ProblemKind, SignSessionStatus, SshKey,
    SshKeyCertificate, SshKeyCertificateDetails, SshKeyCertificateState, SshKeyPolicy,
    SshKeyPolicyEdit, SshKeyState,
};
use chaveiro_session::SuspendWait;
use chaveiro_ssh::agent::{CertificateStatus, KeyState, KeyStatus};
use chaveiro_ssh::certificate::Validity;

use super::count;
use crate::daemon::{DaemonState, ServedKeys};
use crate::helpers::{HelperGuard, SystemInstallAccess, helpers_readable, install_warnings};
use crate::keys::KeyProblem;
use crate::vault::commands;
use crate::{hardening, machine_notes};

/// The key problems, then what is wrong with the daemon's own protection.
pub(crate) fn problems(keys: &[KeyProblem], hardening: Vec<String>) -> Vec<Problem> {
    keys.iter()
        .map(|problem| Problem {
            kind: Some(problem.kind),
            subject: problem.name.clone(),
            message: problem.message.clone(),
            explanation: problem.explanation.clone(),
        })
        .chain(hardening.into_iter().map(|message| Problem {
            kind: Some(ProblemKind::Hardening),
            subject: "hardening".to_owned(),
            message,
            explanation: None,
        }))
        .collect()
}

/// A key's certificate as the control channel shows it. The key id and the principals are
/// the authority's text, so control and direction-changing characters are removed here,
/// once, for every client that shows them.
pub(crate) fn wire_certificate(status: &CertificateStatus) -> SshKeyCertificate {
    let (certificate, validity) = match status {
        CertificateStatus::Found { certificate, validity } => (certificate, validity),
        CertificateStatus::Unusable { reason } => {
            return SshKeyCertificate {
                state: SshKeyCertificateState::Unusable,
                problem: Some(reason.clone()),
                details: None,
            };
        }
    };
    let key_id = without_disguises(&certificate.key_id);
    let details = SshKeyCertificateDetails {
        key_id: key_id.clone(),
        serial: certificate.serial,
        principals: certificate
            .principals
            .iter()
            .map(|principal| without_disguises(principal))
            .collect(),
        valid_after: certificate.valid_after,
        valid_before: (certificate.valid_before != u64::MAX).then_some(certificate.valid_before),
        authority: certificate.authority.clone(),
    };
    let which = format!("key id {key_id:?}, serial {}", certificate.serial);
    let (state, problem) = match validity {
        Validity::Valid { .. } => (SshKeyCertificateState::Offered, None),
        Validity::NotYetValid { from } => (
            SshKeyCertificateState::NotYetValid,
            Some(format!(
                "(certificate): expected one valid now | received: one valid from {} ({which})",
                utc_time_words(*from)
            )),
        ),
        Validity::Expired { at } => (
            SshKeyCertificateState::Expired,
            Some(format!(
                "(certificate): expected one valid now | received: one that ended {} ({which})",
                utc_time_words(*at)
            )),
        ),
    };
    SshKeyCertificate { state, problem, details: Some(details) }
}

/// One problem for each key whose certificate is not offered. They are not in the problems
/// of a reload: the key is served, and a reload that returns problems exits with a failure.
fn certificate_problems(keys: &[KeyStatus]) -> Vec<Problem> {
    keys.iter()
        .filter_map(|key| {
            let problem = wire_certificate(key.certificate.as_ref()?).problem?;
            Some(Problem {
                kind: Some(ProblemKind::Certificate),
                subject: key.name.clone(),
                message: problem,
                explanation: None,
            })
        })
        .collect()
}

/// The warnings about where the programs the daemon starts live: a directory or a program
/// that the user's own programs can write. Nothing for a daemon with no such programs.
fn install_problems(guards: &[Arc<HelperGuard>]) -> Vec<Problem> {
    let programs: Vec<PathBuf> = guards.iter().map(|guard| guard.program().to_owned()).collect();
    install_warnings(&SystemInstallAccess, &programs).into_iter().map(Problem::from).collect()
}

/// Whether the user's programs can read the helpers that harden themselves. Only Linux
/// has a difference to make of it: see [`helpers_readable`].
fn helpers_readable_by_the_user(guards: &[Arc<HelperGuard>]) -> Option<bool> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let programs: Vec<PathBuf> = guards
        .iter()
        .filter(|guard| guard.hardens_itself())
        .map(|guard| guard.program().to_owned())
        .collect();
    helpers_readable(&SystemInstallAccess, &programs)
}

/// The machine notes of the status: the settings read now, hibernation only while a suspend
/// leaves something unlocked, the credential store when it is the files, and whether a
/// suspend waits for the lock while something locks on it.
fn machine_notes_of(
    state: &DaemonState,
    served: &ServedKeys<'_>,
) -> Vec<chaveiro_proto::MachineNote> {
    let context = note_context_of(state, served);
    let paths = &state.options.paths;
    let readings = read_machine_settings(&[paths.state_dir.as_path(), paths.cache_dir.as_path()]);
    machine_notes::machine_notes(&readings, &context)
}

/// What the machine notes take from the daemon. Everything locks on a suspend only when
/// every vault does; a suspend waits for the lock as soon as one vault locks on it.
pub(crate) fn note_context_of(
    state: &DaemonState,
    served: &ServedKeys<'_>,
) -> machine_notes::NoteContext {
    use chaveiro_core::policy::RelockEvent;
    let relock_on = || served.all.iter().map(|key| (key.kind, &key.policy.relock_on));
    machine_notes::NoteContext {
        everything_locks_on_suspend: machine_notes::everything_locks_on_suspend(
            state.every_vault_relocks_on(RelockEvent::Suspend, served),
            relock_on(),
        ),
        credential_files: state
            .vaults()
            .iter()
            .find(|vault| vault.credential_store_in_files)
            .and_then(|vault| vault.credential_store.clone()),
        suspend_wait: machine_notes::something_locks_on_suspend(
            state.some_vault_relocks_on(RelockEvent::Suspend, served),
            relock_on(),
        )
        .then(|| suspend_wait_of(state)),
        sealed_in_kernel: hardening::sealing_backend() == machine_notes::AF_ALG_BACKEND,
    }
}

/// Whether a suspend waits for the lock now, from the session monitor. Without one, Linux
/// has nothing that waits; macOS and Windows are left to their own notification.
fn suspend_wait_of(state: &DaemonState) -> SuspendWait {
    match state.suspend_wait.get() {
        Some(reader) => reader.get(),
        None if cfg!(target_os = "linux") => {
            SuspendWait::Racing("the session monitor did not start".to_owned())
        }
        None => SuspendWait::Notification,
    }
}

pub(super) fn status(state: &DaemonState) -> DaemonStatus {
    // Read once for every part of the answer that speaks of the keys.
    let served = state.served_keys();
    let keys = &served.all;
    let paths = &state.options.paths;
    let baseline = state.baseline.report();
    let mut key_problems = state.problems();
    key_problems.extend(baseline.problem);
    key_problems.extend(state.openssh.problem());
    DaemonStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pid: std::process::id(),
        started: rfc3339_utc(state.started),
        uptime_seconds: state.uptime().as_secs(),
        config_file: state.options.config_file.display().to_string(),
        agent_endpoint: paths.agent.to_string(),
        identity_agent: paths.agent.identity_agent(),
        wsl_endpoint: paths.wsl.as_ref().map(ToString::to_string),
        wsl_listeners: state.wsl_listeners.snapshot(),
        sign_sessions: state.agent.sign_sessions().into_iter().map(wire_sign_session).collect(),
        prompter: state.prompter.display().to_string(),
        prompter_available: state.agent.prompter() != Prompter::Unavailable,
        keys: count(keys.len()),
        unlocked_keys: count(
            keys.iter().filter(|key| matches!(key.state, KeyState::Unlocked { .. })).count(),
        ),
        hardening: hardening::measures_in_effect(),
        sealing: Some(hardening::sealing_backend()),
        helpers_readable: helpers_readable_by_the_user(&state.helper_guards),
        update_installed: state.executable.replaced(),
        // What the daily check kept, verified again here; nothing is fetched.
        update_available: crate::update_check::available_version(
            &state.config_in_effect().update,
            &chaveiro_update::store::UpdateStore::new(&paths.state_dir),
            &chaveiro_update::signers::TrustedSigners::embedded(),
            env!("CARGO_PKG_VERSION"),
        ),
        // What `chaveiro update apply` must obey: the setting held to the approved one.
        update_install: Some(state.config_in_effect().update.install.as_str().to_owned()),
        window_shortcut: state.window_config().shortcut.map(|shortcut| shortcut.to_string()),
        window_auto_type: state.window_config().auto_type,
        // The default vault, or the first, for the clients that read one; then all of them.
        vault: state
            .default_or_first_vault()
            .map(|vault| commands::status_among(state, vault, &served)),
        vaults: state
            .vaults()
            .iter()
            .map(|vault| commands::row_of(state, vault, &served))
            .collect(),
        credential_store: state
            .default_or_first_vault()
            .and_then(|vault| vault.credential_store.clone()),
        configuration: Some(chaveiro_proto::ConfigurationStatus {
            verified: baseline.verified,
            detail: baseline.detail,
            explanation: Some(baseline.explanation),
        }),
        machine: machine_notes_of(state, &served),
        problems: problems(&key_problems, hardening::problems())
            .into_iter()
            .chain(certificate_problems(keys))
            .chain(state.helper_guards.iter().filter_map(|guard| guard.problem()))
            .chain(install_problems(&state.helper_guards))
            .collect(),
        // The daemon answers every request of the protocol crate it is built with.
        capabilities: Some(chaveiro_proto::capabilities()),
    }
}

/// The error for a request naming `name`, which is none of the `served` keys.
pub(crate) fn unknown_key(served: &[KeyStatus], name: &str) -> ControlError {
    let names: Vec<&str> = served.iter().map(|served| served.name.as_str()).collect();
    let message = if names.is_empty() {
        // "one of: no key is served" would read as a key of that name. Say what is wrong,
        // and where the list that would help is.
        format!(
            "(key): expected the name of a served key | received: {name:?}; no key is served, \
             `chaveiro ssh keys` says why"
        )
    } else {
        format!("(key): expected one of: {} | received: {name:?}", names.join(" | "))
    };
    ControlError::new(ErrorCode::UnknownKey, message)
}

/// A key as the control channel shows it, policy values in configuration syntax, with
/// what an edit of its policy may do.
pub(crate) fn ssh_key(status: &KeyStatus, policy_edit: SshKeyPolicyEdit) -> SshKey {
    SshKey {
        name: status.name.clone(),
        fingerprint: status.public.fingerprint.clone(),
        algorithm: status.public.algorithm.clone(),
        // A key the agent serves has a blob that decoded once already.
        public_key: status.public.authorized_keys_line(&status.name).unwrap_or_default(),
        source: status.kind.into(),
        state: match status.state {
            KeyState::Locked => SshKeyState::Locked,
            KeyState::Unlocked { remaining } => SshKeyState::Unlocked {
                remaining_seconds: remaining.map(|remaining| remaining.as_secs()),
            },
            KeyState::OnDevice => SshKeyState::OnDevice,
        },
        passphrase: Some(status.protection == Protection::Passphrase),
        policy: wire_policy(&status.policy),
        policy_edit: Some(policy_edit),
        certificate: status.certificate.as_ref().map(wire_certificate),
    }
}

/// A signing session as `status` lists it.
fn wire_sign_session(session: SessionInForce<String>) -> SignSessionStatus {
    SignSessionStatus {
        key: session.scope.key,
        origin: session.scope.origin.label(),
        namespace: session.scope.namespace,
        program: session.program,
        pid: session.pid,
        remaining_seconds: session.remaining.as_secs(),
    }
}

/// A policy as the control channel writes it: values in configuration syntax.
pub(crate) fn wire_policy(policy: &KeyPolicy) -> SshKeyPolicy {
    SshKeyPolicy {
        gate: policy.gate.to_string(),
        retain: policy.retain.to_string(),
        max_retain: policy.max_retain.to_string(),
        relock_on: policy.relock_on.iter().map(ToString::to_string).collect(),
        origins: policy.origins.iter().map(ToString::to_string).collect(),
        gui_only: policy.prompt == PromptMode::GuiOnly,
        burst: policy.burst,
        sign_session: format_sign_session(policy.sign_session),
    }
}

#[cfg(test)]
mod tests;
