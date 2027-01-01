// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `ssh-add`, and `ssh-tpm-delete` for a key read from a file.
//!
//! The daemon writes the entry into the configuration file it loaded, keeping the file's
//! comments and layout, under the rules of a reload: what the new entry loosens is asked
//! about in the daemon's dialog, and a refusal writes nothing. An edit of a file that the
//! user has not approved, or that changed since it was loaded, is refused.

use std::sync::PoisonError;

use chaveiro_core::config::Config;
use chaveiro_core::config_edit::{NewFileEntry, add_file_entry, remove_entry};
use chaveiro_core::engine::Prompter;
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_proto::{ErrorCode, Response, SshKey};

use chaveiro_core::audit::AuditOutcome;

use crate::control::Caller;
use crate::daemon::DaemonState;
use crate::policy_edit::{LoadedFile, Refused, load_written, rewrite_refused, served_after};
use crate::reload_approval::{LooseningVerdict, PrompterCounts, approve_loosening};
use crate::tpm_keys::{Attempt, record};
use crate::vault::commands::{audit_outcome_of, not_answered};

/// What the audit record of an approval dialog opened by `ssh-add` starts with.
const ADD_PURPOSE_PREFIX: &str = "add a key file that loosens";

/// Answers `ssh-add`: writes the entry `name` and serves its key.
pub(crate) fn add(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    entry: &NewFileEntry<'_>,
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let mut attempt = Attempt::default();
    let result = write_entry(state, caller, name, entry, &mut attempt);
    record(state, caller, name, &attempt, result.as_ref().err());
    match result {
        Ok(key) => Response::SshKeyAdded {
            key: Box::new(key),
            config_file: state.options.config_file.display().to_string(),
        },
        Err(refused) => Response::Error(refused.error),
    }
}

/// Answers `ssh-tpm-delete` for the entry `name` of the key file `path`: removes the entry
/// and leaves the file. As a reload that removes a key, it asks nothing.
pub(crate) fn remove(state: &DaemonState, caller: &Caller<'_>, name: &str, path: &str) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let attempt = Attempt {
        purpose: Some(format!("removed the entry of the key file {path}")),
        ..Attempt::default()
    };
    let result = drop_entry(state, name);
    record(state, caller, name, &attempt, result.as_ref().err());
    match result {
        Ok(()) => Response::SshEntryRemoved { name: name.to_owned(), path: path.to_owned() },
        Err(refused) => Response::Error(refused.error),
    }
}

/// The configuration file as the agent loaded it, for an edit that `redo` words.
fn loaded_file(state: &DaemonState, redo: &'static str) -> Result<LoadedFile, Refused> {
    LoadedFile::checked(state, ConfigFile::new(&state.options.config_file), redo)
}

fn drop_entry(state: &DaemonState, name: &str) -> Result<(), Refused> {
    let loaded = loaded_file(state, "remove the key again")?;
    let without = remove_entry(loaded.text(), name).map_err(rewrite_refused)?;
    loaded.replace(&without, "the entry removed")?;
    load_written(state, &loaded.path, &without, None)
}

fn write_entry(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    entry: &NewFileEntry<'_>,
    attempt: &mut Attempt,
) -> Result<SshKey, Refused> {
    // A relative path would be read from wherever the agent happens to run.
    if !(entry.path.starts_with("~/") || std::path::Path::new(entry.path).is_absolute()) {
        return Err(Refused::new(
            AuditOutcome::Refused,
            ErrorCode::InvalidConfiguration,
            "relative-path",
            format!(
                "(key file): expected an absolute path or one starting with ~/ | received: {:?}",
                entry.path
            ),
        ));
    }
    let loaded = loaded_file(state, "add the key again")?;
    let written = add_file_entry(loaded.text(), name, entry).map_err(rewrite_refused)?;
    let config = written.parse::<Config>().map_err(|errors| {
        rewrite_refused(chaveiro_core::config_edit::PolicyEditError::InvalidAfter(errors))
    })?;
    // Loaded as the agent would serve it, before anybody is asked and before anything is
    // written: a file that cannot be read, is of an unsupported kind or holds a key another
    // entry has is refused.
    let keys = state.keys_of(&config);
    let Some(served) = keys.entries.iter().find(|key| key.name == name) else {
        let why = keys
            .problems
            .iter()
            .find(|problem| problem.name == name)
            .map_or_else(|| "the key did not load".to_owned(), |problem| problem.message.clone());
        return Err(Refused::new(AuditOutcome::Refused, ErrorCode::Failed, "key-unusable", why));
    };
    let fingerprint = served.public.fingerprint.clone();
    attempt.fingerprint = Some(fingerprint.clone());
    attempt.purpose = Some(format!("added the key file {}", entry.path));
    if let LooseningVerdict::Asked(asked) =
        approve_loosening(state, caller, &config, PrompterCounts::Yes)
    {
        asked.record(state, caller, ADD_PURPOSE_PREFIX);
        if !asked.accepted() {
            // The dialog's record says how it ended.
            attempt.unrecorded = true;
            let outcome = asked.outcome;
            return Err(Refused {
                outcome: audit_outcome_of(&outcome),
                error: not_answered(
                    &format!("ssh add {name:?}"),
                    "an approval of what it loosens",
                    outcome,
                    Prompter::Graphical,
                ),
            });
        }
    }
    loaded.replace(&written, "the configuration written")?;
    state.load(config, Some(written));
    served_after(state, &fingerprint, "it was added")
}

#[cfg(test)]
mod tests;
