// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `vault-setup`: the first vault of a configuration that names none, from the
//! window's form or `chaveiro vault keepass create --save`.
//!
//! The daemon adds `[vault]` to the file it loaded ([`add_first_vault`]), asks about it as a
//! reload that adds a vault does, in words of its own, writes it, and opens the vault without a
//! restart. Only a first vault is taken this way: the vaults of a running daemon are
//! otherwise fixed at start.

use std::path::Path;
use std::sync::PoisonError;

use chaveiro_core::audit::AuditOutcome;
use chaveiro_core::config::{VaultSource, expand_home};
use chaveiro_core::engine::Prompter;
use chaveiro_core::settings_edit::{FirstVault, SettingsEditError, add_first_vault};
use chaveiro_proto::{ControlError, ErrorCode, NewVaultSource, Response};

use crate::control::Caller;
use crate::daemon::DaemonState;
use crate::policy_edit::LoadedFile;
use crate::reload_approval::{LooseningVerdict, approve_first_vault};
use crate::settings_edit::{config_file, record_settings, refused};
use crate::vault::commands::{audit_outcome_of, not_answered};

/// Answers `vault-setup`. One edit, policy edit or reload runs at a time.
pub(crate) fn set_up(
    state: &DaemonState,
    caller: &Caller<'_>,
    source: &NewVaultSource,
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    // A vault of the file that a reload brought, or one a reload took out of the file and
    // the daemon still holds: both wait for a restart.
    if state.has_vaults() || !state.config_in_effect().vaults.is_empty() {
        return refused(
            ErrorCode::NotAllowed,
            "vault-exists",
            "(vault): expected an agent without a vault | received: one with a vault; restart \
             the agent (`chaveiro stop`, then `chaveiro-agent`) after changing it in the file"
                .to_owned(),
        );
    }
    let loaded = match LoadedFile::checked(state, config_file(state), "set up the vault again") {
        Ok(loaded) => loaded,
        Err(refused) => return Response::Error(refused.error),
    };
    let path = &loaded.path;
    let rewrite = match add_first_vault(loaded.text(), &first_vault(source)) {
        Ok(rewrite) => rewrite,
        Err(error) => {
            let (code, reason) = match error {
                SettingsEditError::VaultAlreadyNamed => (ErrorCode::NotAllowed, "vault-exists"),
                _ => (ErrorCode::InvalidConfiguration, "invalid-setting"),
            };
            return refused(code, reason, error.to_string());
        }
    };
    let Some(vault) = rewrite.config.vaults.first() else {
        return refused(
            ErrorCode::Failed,
            "no-vault",
            format!("({path}): expected a vault in the new configuration | received: none"),
        );
    };
    // Before anything is asked: a mistyped path would be written and open nothing.
    if let Some(problem) = missing_file(&vault.source, &state.options.home) {
        return refused(ErrorCode::Failed, "no-such-file", problem);
    }
    let change = vec![format!("vault none → {}", vault.source.label())];
    let verdict = approve_first_vault(state, caller, &rewrite.config);
    let approval = match &verdict {
        LooseningVerdict::Asked(asked) if asked.accepted() => Some(asked.approval),
        LooseningVerdict::Asked(asked) => {
            if asked.outcome.is_worth_recording() {
                let outcome = audit_outcome_of(&asked.outcome);
                record_settings(
                    state,
                    caller,
                    &change,
                    outcome,
                    None,
                    asked.outcome.audit_reason(),
                );
            }
            let refusal = not_answered(
                "vault setup",
                "an approval of the new vault",
                asked.outcome.clone(),
                Prompter::Graphical,
            );
            return Response::Error(ControlError {
                message: format!("{}\nNothing was written.", refusal.message),
                ..refusal
            });
        }
        // A vault the file did not have always loosens: without a dialog nothing is taken.
        LooseningVerdict::Nothing(_) => {
            return refused(
                ErrorCode::Failed,
                "not-asked",
                "(vault setup): expected an approval dialog for the new vault | received: \
                 nothing to ask; nothing was written"
                    .to_owned(),
            );
        }
    };
    if let Err(error) = loaded.replace(&rewrite.text, "the configuration written") {
        let reason = error.error.reason.as_deref();
        record_settings(state, caller, &change, error.outcome, approval, reason);
        return Response::Error(error.error);
    }
    record_settings(state, caller, &change, AuditOutcome::Allowed, approval, None);
    let as_at_start = state.baseline_first_vault(&rewrite.config, vault);
    let approve = || state.baseline.approve_source(&vault.name, &vault.source.identity());
    // Held to a baseline as a start holds it, the file is applied before its source is
    // approved: a start knows of no approval, and would not hold another vault to the old
    // one's settings. A baseline of this run takes the approval first, to seal it with them.
    if !as_at_start {
        approve();
    }
    let opened = state.add_first_vault(vault);
    if as_at_start {
        state.load_as_at_start(rewrite.config.clone(), rewrite.text.clone());
        approve();
        state.follow_source_approvals();
    } else {
        state.load_compared(rewrite.config.clone(), Some(rewrite.text.clone()), verdict.compared());
    }
    match opened {
        Ok(()) => Response::VaultSetUp { config_file: path.clone() },
        Err(problem) => refused(
            ErrorCode::NoVault,
            "vault-unopened",
            format!(
                "({path}): the vault was written, and the agent could not open it: {problem}; \
                 fix it and restart the agent"
            ),
        ),
    }
}

/// `source` as the configuration editor takes it.
fn first_vault(source: &NewVaultSource) -> FirstVault {
    match source {
        NewVaultSource::Bitwarden { server, email } => FirstVault::Bitwarden {
            server: server.trim().to_owned(),
            email: email
                .as_deref()
                .map(str::trim)
                .filter(|email| !email.is_empty())
                .map(Into::into),
        },
        NewVaultSource::Keepass { path, key_file } => FirstVault::Keepass {
            path: path.trim().to_owned(),
            key_file: key_file
                .as_deref()
                .map(str::trim)
                .filter(|file| !file.is_empty())
                .map(Into::into),
        },
    }
}

/// Why `source` names a database or a key file that is not a file.
fn missing_file(source: &VaultSource, home: &Path) -> Option<String> {
    let VaultSource::KeePass { path, key_file, .. } = source else { return None };
    let missing = |what: &str, written: &str| {
        let file = expand_home(written, home);
        (!file.is_file())
            .then(|| format!("({what}): expected a file | received: none at {}", file.display()))
    };
    missing("database", path)
        .or_else(|| key_file.as_deref().and_then(|key_file| missing("key file", key_file)))
}

#[cfg(test)]
mod tests;
