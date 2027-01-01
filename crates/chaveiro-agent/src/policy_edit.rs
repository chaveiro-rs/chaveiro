// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `ssh-set-policy`: changes a key's policy in the configuration file.
//!
//! The daemon does the whole edit. It validates the policy with the configuration's own
//! rules, asks the user in its dialog, writes the change into the file it loaded, keeping
//! comments and layout, and reloads. The dialog is the only approval: never a client's
//! terminal, never the window's trust, a burst or `prompt = false`. A change that loosens
//! the key asks for what protects it at rest: the passphrase of a key file that has one,
//! the master password for a vault key.

use std::collections::BTreeMap;
use std::sync::PoisonError;

use chaveiro_core::audit::{AuditAction, AuditOutcome, AuditSink};
use chaveiro_core::config::Config;
use chaveiro_core::config_edit::{EditedKey, PolicyEditError, rewrite_policy};
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::policy_change::{PolicyChange, PolicyText, changes_line, policy_changes};
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, Response, SshKey, SshKeyPolicy, SshKeyPolicyEdit};
use chaveiro_ssh::agent::{Judgement, KeyStatus, QuestionOutcome};
use chaveiro_ssh::key::{PublicKeyInfo, UnlockError};

use crate::control::{Caller, ssh_key, unknown_key, wire_policy};
use crate::daemon::{DaemonState, OpenVault};
use crate::vault::VaultState;
use crate::vault::commands::{audit_outcome_of, judge_master_password, not_answered, vault_event};

/// What blocks the edit of a vault key's policy while the vault is locked.
const VAULT_LOCKED: &str = "unlock the vault to change the policy of its keys";

/// How far an edit may take each served key, as `ssh-keys` reports it.
pub(crate) struct EditLimits {
    /// What the unlocked vaults' items carry, by the fingerprint of their key: the policy of
    /// every item of the serving vault that holds it, together.
    carried: BTreeMap<String, KeyPolicy>,
    /// Whether a vault is locked, or there is none: a key not among `carried` may be one
    /// whose policy no vault can vouch for now.
    some_vault_locked: bool,
}

impl EditLimits {
    /// The limits as the vaults stand now.
    pub(crate) fn of(state: &DaemonState) -> Self {
        let mut carried = BTreeMap::new();
        for vault in state.vaults().iter().filter(|vault| is_unlocked(vault)) {
            for (fingerprint, item) in vault.service.serving_items() {
                // Of two vaults that hold a key, the one that serves it counts.
                let serves = || {
                    state
                        .vault_of_key(&fingerprint)
                        .is_some_and(|serving| std::ptr::eq(serving, vault))
                };
                if !carried.contains_key(&fingerprint) || serves() {
                    let policy = item.policy.unwrap_or_else(KeyPolicy::vault_default);
                    carried.insert(fingerprint, policy);
                }
            }
        }
        let some_vault_locked =
            state.vaults().is_empty() || state.vaults().iter().any(|vault| !is_unlocked(vault));
        Self { carried, some_vault_locked }
    }

    /// What an edit of `key` may do: anything for a key file; at most what the item
    /// carries for a vault key, and nothing while the vault is locked.
    pub(crate) fn for_key(&self, key: &KeyStatus) -> SshKeyPolicyEdit {
        if key.kind.policy_is_in_file() {
            return SshKeyPolicyEdit::default();
        }
        match self.carried.get(&key.public.fingerprint) {
            Some(policy) => SshKeyPolicyEdit { ceiling: Some(wire_policy(policy)), blocked: None },
            None if self.some_vault_locked => {
                SshKeyPolicyEdit { ceiling: None, blocked: Some(VAULT_LOCKED.to_owned()) }
            }
            None => SshKeyPolicyEdit {
                ceiling: None,
                blocked: Some("the vault no longer holds this key; sync the vault".to_owned()),
            },
        }
    }
}

fn is_unlocked(vault: &OpenVault) -> bool {
    matches!(vault.service.state(), VaultState::Unlocked { .. })
}

/// An edit that did not happen: the answer for the client and the outcome for the log.
#[derive(Debug)]
pub(crate) struct Refused {
    pub(crate) outcome: AuditOutcome,
    pub(crate) error: ControlError,
}

impl Refused {
    pub(crate) fn new(
        outcome: AuditOutcome,
        code: ErrorCode,
        reason: &str,
        message: String,
    ) -> Self {
        Self { outcome, error: ControlError::new(code, message).with_reason(reason) }
    }

    /// The file loosens what the user approved before the agent restarted, and nobody
    /// approved that yet. An edit writes the file it read and loads it, which would load
    /// those settings unasked. `redo` says what to do again.
    fn file_not_approved(path: &str, redo: &str) -> Self {
        Self::new(
            AuditOutcome::Refused,
            ErrorCode::Failed,
            "config-not-approved",
            format!(
                "({path}): expected a configuration the user approved | received: a file that \
                 loosens what was approved before the agent started; nothing was written. Run \
                 `chaveiro reload` to be asked about it, then {redo}"
            ),
        )
    }

    /// The file is not the one the agent loaded: someone else edited it.
    fn config_changed(path: &str, redo: &str) -> Self {
        Self::new(
            AuditOutcome::Refused,
            ErrorCode::Failed,
            "config-changed",
            format!(
                "({path}): expected the configuration the agent loaded | received: a file \
                 edited since; nothing was written. Run `chaveiro reload` to load it, then {redo}"
            ),
        )
    }
}

/// What an edit came to so far, for its audit record.
#[derive(Debug, Default)]
struct Attempt {
    changes: Vec<PolicyChange>,
    /// How the user approved, once they did.
    approval: Option<&'static str>,
    /// The key's fingerprint, once the key is known.
    fingerprint: Option<String>,
    /// True for a retry refused during a pause after its first: it leaves no record. See
    /// [`QuestionOutcome::is_worth_recording`].
    unrecorded: bool,
}

/// Answers `ssh-set-policy` for key `name`. One edit runs at a time; each one that would
/// change something is recorded, whatever its outcome.
pub(crate) fn set_policy(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    wanted: &SshKeyPolicy,
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let mut attempt = Attempt::default();
    let result = edit(state, caller, name, wanted, &mut attempt);
    let (outcome, reason) = match &result {
        Ok(_) => (AuditOutcome::Allowed, None),
        Err(refused) => (refused.outcome, refused.error.reason.clone()),
    };
    // An edit that asks for the policy the key has already writes and asks nothing.
    if (result.is_err() || !attempt.changes.is_empty()) && !attempt.unrecorded {
        state.audit.record(chaveiro_core::audit::AuditEvent {
            subject_id: attempt.fingerprint.clone(),
            purpose: Some(changes_line(&attempt.changes)).filter(|line| !line.is_empty()),
            approval: attempt.approval.map(str::to_owned),
            reason,
            ..vault_event(AuditAction::Policy, outcome, name, caller)
        });
    }
    match result {
        Ok(key) => Response::SshPolicySet {
            key: Box::new(key),
            changes: attempt.changes.iter().map(ToString::to_string).collect(),
        },
        Err(refused) => Response::Error(refused.error),
    }
}

fn edit(
    state: &DaemonState,
    caller: &Caller<'_>,
    name: &str,
    wanted: &SshKeyPolicy,
    attempt: &mut Attempt,
) -> Result<SshKey, Refused> {
    let served = state.agent.statuses();
    let Some(status) = served.iter().find(|served| served.name == name) else {
        return Err(Refused {
            outcome: AuditOutcome::Refused,
            error: unknown_key(&served, name).with_reason("unknown-key"),
        });
    };
    attempt.fingerprint = Some(status.public.fingerprint.clone());
    let requested = requested_policy(name, wanted)?;
    attempt.changes = policy_changes(&status.policy, &requested);
    if attempt.changes.is_empty() {
        return Ok(ssh_key(status, EditLimits::of(state).for_key(status)));
    }

    let vault = match status.kind {
        prompt::KeySource::File
        | prompt::KeySource::SecurityKey
        | prompt::KeySource::Tpm
        | prompt::KeySource::SecureEnclave => None,
        prompt::KeySource::Vault => Some(vault_item_of(state, status)?),
    };
    let loaded = LoadedFile::of(state)?;
    let edited = match &vault {
        None => EditedKey::File { name },
        Some(item) => EditedKey::Vault {
            item_id: &item.id,
            fingerprint: &status.public.fingerprint,
            item_name: &item.name,
            carried: &item.carried,
            served_name: name,
            vault: item.vault.named_table.then_some(item.vault.name.as_str()),
        },
    };
    let rewrite = rewrite_policy(loaded.text(), &edited, &status.policy, &requested)
        .map_err(rewrite_refused)?;
    if vault.is_some() {
        check_it_would_be_served(state, status, &requested, &rewrite.text)?;
    }

    let loosens = attempt.changes.iter().any(|change| change.loosens);
    let (ask, approval) = match (&vault, loosens) {
        (_, false) => (prompt::Ask::Confirm, "confirm"),
        (Some(_), true) => (prompt::Ask::MasterPassword, "master-password"),
        (None, true) if status.protection == Protection::Passphrase => {
            (prompt::Ask::Passphrase, "passphrase")
        }
        (None, true) => (prompt::Ask::Confirm, "confirm"),
    };
    let outcome = ask_about_edit(state, caller, status, &attempt.changes, ask, vault.as_ref());
    if !matches!(outcome, QuestionOutcome::Accepted) {
        attempt.unrecorded = !outcome.is_worth_recording();
        return Err(Refused {
            outcome: audit_outcome_of(&outcome),
            error: not_answered(
                &format!("ssh policy {name:?}"),
                "an approval",
                outcome,
                Prompter::Graphical,
            ),
        });
    }
    attempt.approval = Some(approval);

    loaded.replace(&rewrite.text, "the configuration written")?;
    let before = state.config_in_effect();
    load_written(state, &loaded.path, &rewrite.text, Some((name, &status.public.fingerprint)))?;
    // The file may carry a hand edit besides this one, as a reload would.
    crate::settings_edit::withdraw_login_password_keys(state, caller, &before);
    served_after(state, &status.public.fingerprint, "the edit")
}

/// The policy `wanted` names, checked as the configuration checks a key's settings.
fn requested_policy(name: &str, wanted: &SshKeyPolicy) -> Result<KeyPolicy, Refused> {
    PolicyText {
        gate: &wanted.gate,
        retain: &wanted.retain,
        max_retain: &wanted.max_retain,
        relock_on: &wanted.relock_on,
        origins: &wanted.origins,
        gui_only: wanted.gui_only,
        burst: wanted.burst,
        sign_session: &wanted.sign_session,
    }
    .parse(name)
    .map_err(|errors| {
        Refused::new(
            AuditOutcome::Refused,
            ErrorCode::InvalidConfiguration,
            "invalid-policy",
            errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("\n"),
        )
    })
}

/// The vault item behind a served vault key.
struct EditedItem<'a> {
    vault: &'a OpenVault,
    id: String,
    name: String,
    /// What it carries, tightened by the other items of the vault that hold the key.
    carried: KeyPolicy,
}

/// Refuses an edit of the vault key `status` that the file `written` would not bring to
/// `requested`: the edit changes one entry, and another one that names the key, or an item
/// that holds it too, may ask for more.
fn check_it_would_be_served(
    state: &DaemonState,
    status: &KeyStatus,
    requested: &KeyPolicy,
    written: &str,
) -> Result<(), Refused> {
    let config = written
        .parse::<Config>()
        .map_err(|errors| rewrite_refused(PolicyEditError::InvalidAfter(errors)))?;
    let keys = state.keys_of(&config).entries;
    let Some(served) = keys.iter().find(|key| key.public.fingerprint == status.public.fingerprint)
    else {
        return Ok(());
    };
    let missed: Vec<String> = policy_changes(&served.policy, requested)
        .iter()
        .map(|change| {
            format!(
                "(keys.{}.{}): expected at most what every item and entry with this key allows, \
                 {} | received: {}",
                status.name, change.setting, change.from, change.to
            )
        })
        .collect();
    if missed.is_empty() {
        return Ok(());
    }
    Err(Refused::new(
        AuditOutcome::Refused,
        ErrorCode::NotAllowed,
        "beyond-item",
        missed.join("\n"),
    ))
}

fn vault_item_of<'a>(
    state: &'a DaemonState,
    status: &KeyStatus,
) -> Result<EditedItem<'a>, Refused> {
    let refused =
        |code, reason, message: String| Refused::new(AuditOutcome::Refused, code, reason, message);
    // The vault whose items hold the key. With none, the default one, whose answer says
    // that it is locked or holds no such item.
    let held_by = state.vault_of_key(&status.public.fingerprint);
    let vault = held_by.or_else(|| state.default_or_first_vault()).ok_or_else(|| {
        refused(
            ErrorCode::NoVault,
            "no-vault",
            "(vault): expected the vault that serves the key | received: none".to_owned(),
        )
    })?;
    // A locked vault's list is a copy nothing authenticates: it cannot say what the item
    // allows, so it cannot say what the entry may do.
    if !is_unlocked(vault) {
        return Err(refused(
            ErrorCode::VaultLocked,
            "vault-locked",
            format!(
                "(vault {}): expected an unlocked vault | received: locked; {VAULT_LOCKED}",
                vault.source
            ),
        ));
    }
    let item =
        vault.service.serving_items().remove(&status.public.fingerprint).ok_or_else(|| {
            refused(
                ErrorCode::Failed,
                "unknown-item",
                format!(
                    "(vault {}): expected an item with key {} | received: none; sync the vault",
                    vault.source, status.public.fingerprint
                ),
            )
        })?;
    Ok(EditedItem {
        vault,
        id: item.id,
        name: item.name,
        carried: item.policy.unwrap_or_else(KeyPolicy::vault_default),
    })
}

/// The configuration file as an edit starts from it: holding what the agent loaded.
pub(crate) struct LoadedFile {
    pub(crate) file: ConfigFile,
    pub(crate) path: String,
    before: Option<String>,
    /// What a refusal of the file tells the user to do again.
    redo: &'static str,
}

impl LoadedFile {
    /// Reads the file `state` loaded for an edit of a key, refusing one edited since and one
    /// that loosens what the user approved.
    pub(crate) fn of(state: &DaemonState) -> Result<Self, Refused> {
        let file = ConfigFile::new(&state.options.config_file);
        Self::checked(state, file, "edit the policy again")
    }

    /// As [`LoadedFile::of`], for the edit of `file` that `redo` words.
    pub(crate) fn checked(
        state: &DaemonState,
        file: ConfigFile,
        redo: &'static str,
    ) -> Result<Self, Refused> {
        let path = file.path().display().to_string();
        let before = read(&file)?;
        if before != state.config_text() {
            return Err(Refused::config_changed(&path, redo));
        }
        if state.file_is_held_back() {
            return Err(Refused::file_not_approved(&path, redo));
        }
        Ok(Self { file, path, before, redo })
    }

    /// The text of the file, empty when there is none.
    pub(crate) fn text(&self) -> &str {
        self.before.as_deref().unwrap_or_default()
    }

    /// The configuration the text holds.
    pub(crate) fn config(&self) -> Result<Config, Refused> {
        self.text()
            .parse()
            .map_err(|errors| rewrite_refused(PolicyEditError::InvalidBefore(errors)))
    }

    /// Whether the file still reads as it did: a dialog may have stayed open a while.
    pub(crate) fn is_unchanged(&self) -> Result<bool, Refused> {
        Ok(read(&self.file)? == self.before)
    }

    /// Replaces the file with `written` if it still reads as it did. `expected` words a
    /// replacement that fails.
    pub(crate) fn replace(&self, written: &str, expected: &str) -> Result<(), Refused> {
        if !self.is_unchanged()? {
            return Err(Refused::config_changed(&self.path, self.redo));
        }
        self.file.replace(written).map_err(|error| {
            Refused::new(
                AuditOutcome::Failed,
                ErrorCode::Failed,
                "config-unwritable",
                format!("({}): expected {expected} | received: {error}", self.path),
            )
        })
    }
}

/// Loads the text just written, not the file read again: the edit's dialog was its
/// approval, and a file changed in between would load unasked. `approved` is the name and
/// the fingerprint of the key the edit was about, `None` when it removed the entry.
pub(crate) fn load_written(
    state: &DaemonState,
    path: &str,
    written: &str,
    approved: Option<(&str, &str)>,
) -> Result<(), Refused> {
    let config = written.parse::<Config>().map_err(|errors| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::InvalidConfiguration,
            "reload-failed",
            format!("({path}): the edit was written, and the agent could not load it: {errors}"),
        )
    })?;
    let mut compared = state.keys_in_force();
    if let Some((name, fingerprint)) = approved {
        // By fingerprint too: a key file put at the entry's path since is another key.
        let written = config.keys.iter().find(|entry| entry.name == name);
        let policy = written.and_then(|entry| entry.source.own_policy());
        compared.replace(fingerprint, policy);
    }
    state.load_compared(config, Some(written.to_owned()), &compared);
    Ok(())
}

/// Key `fingerprint` as it is served, which `change` should have left it.
pub(crate) fn served_after(
    state: &DaemonState,
    fingerprint: &str,
    change: &str,
) -> Result<SshKey, Refused> {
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
                    "({fingerprint}): expected the key served after {change} | received: not \
                     served; see `chaveiro status`"
                ),
            )
        })
}

/// The refusal of `name`, which no entry of a `device` key has.
pub(crate) fn no_device_key(device: &str, name: &str) -> Refused {
    Refused::new(
        AuditOutcome::Refused,
        ErrorCode::UnknownKey,
        "unknown-key",
        format!(
            "(key): expected the name of a {device} key | received: {name:?}; \
             `chaveiro ssh keys` lists the keys and where each lives"
        ),
    )
}

/// The public key the entry of `name` lists as `line`.
pub(crate) fn listed_public_key(name: &str, line: &str) -> Result<PublicKeyInfo, Refused> {
    PublicKeyInfo::from_openssh_line(line).map_err(|error| {
        Refused::new(
            AuditOutcome::Failed,
            ErrorCode::InvalidConfiguration,
            "invalid-public-key",
            format!("(keys.{name}.public_key): expected a public key line | received: {error}"),
        )
    })
}

pub(crate) fn read(file: &ConfigFile) -> Result<Option<String>, Refused> {
    file.read().map_err(|error| {
        Refused::new(
            AuditOutcome::Refused,
            ErrorCode::Failed,
            "config-unreadable",
            format!(
                "({}): expected a configuration file the agent may rewrite | received: {error}",
                file.path().display()
            ),
        )
    })
}

pub(crate) fn rewrite_refused(error: PolicyEditError) -> Refused {
    let (code, reason) = match &error {
        PolicyEditError::BeyondItem { .. } => (ErrorCode::NotAllowed, "beyond-item"),
        PolicyEditError::NoSuchEntry(_) => (ErrorCode::Failed, "no-entry"),
        PolicyEditError::EntryExists(_) => (ErrorCode::Failed, "entry-exists"),
        PolicyEditError::InvalidName(_) => (ErrorCode::InvalidConfiguration, "invalid-name"),
        PolicyEditError::InvalidBefore(_)
        | PolicyEditError::InvalidAfter(_)
        | PolicyEditError::NotReachable { .. } => {
            (ErrorCode::InvalidConfiguration, "invalid-policy")
        }
    };
    Refused::new(AuditOutcome::Refused, code, reason, error.to_string())
}

/// Asks, in the dialog only, to make `changes` to `key`. A typed passphrase is checked
/// against the key file, a master password against the vault.
fn ask_about_edit(
    state: &DaemonState,
    caller: &Caller<'_>,
    key: &KeyStatus,
    changes: &[PolicyChange],
    ask: prompt::Ask,
    item: Option<&EditedItem<'_>>,
) -> QuestionOutcome {
    // The vault whose master password the dialog takes, when it takes one.
    let asked_of = item.filter(|_| ask == prompt::Ask::MasterPassword).map(|edited| edited.vault);
    let question = caller.question(
        ask,
        prompt::Subject::SshKey {
            name: key.name.clone(),
            fingerprint: key.public.fingerprint.clone(),
            algorithm: key.public.algorithm.clone(),
            source: key.kind,
        },
        prompt::Action::ChangePolicy { changes: changes.iter().map(shown_change).collect() },
        asked_of.and_then(|vault| state.vault_name_for_dialog(vault)),
        asked_of.and_then(|vault| vault.service.unapproved_source()),
    );
    // No terminal: a policy edit is approved in the daemon's own dialog or not at all.
    state.agent.ask_question(question, None, caller.hung_up, &mut |response| match (ask, item) {
        (prompt::Ask::MasterPassword, Some(item)) => judge_master_password(item.vault, response),
        (prompt::Ask::Passphrase, _) => judge_passphrase(state, &key.public.fingerprint, response),
        _ => Judgement::Accept,
    })
}

/// `change` as a dialog shows it.
pub(crate) fn shown_change(change: &PolicyChange) -> prompt::PolicyChange {
    prompt::PolicyChange {
        setting: change.setting.as_str().to_owned(),
        from: change.from.clone(),
        to: change.to.clone(),
        loosens: change.loosens,
    }
}

/// What the passphrase typed for the key with `fingerprint` comes to.
fn judge_passphrase(
    state: &DaemonState,
    fingerprint: &str,
    response: &prompt::PromptResponse,
) -> Judgement {
    let passphrase = response.secret.as_ref().map_or("", prompt::Secret::expose);
    match state.agent.check_key_secret(fingerprint, passphrase) {
        Ok(()) => Judgement::Accept,
        Err(UnlockError::WrongSecret | UnlockError::SecretRequired) => {
            Judgement::Wrong(prompt::Rejection::WrongPassphrase.into())
        }
        Err(other) => Judgement::Stop(other.to_string()),
    }
}

#[cfg(test)]
mod tests;
