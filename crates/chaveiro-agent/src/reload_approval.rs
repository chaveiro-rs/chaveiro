// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `reload`: loads the configuration file again, asking first when it loosens.
//!
//! The file is read and compared with what is in force before anything is applied. Each
//! key the new file would serve is matched by fingerprint, so a renamed key is the same
//! key, and its policy is compared with [`policy_changes`]; a key file that was not served
//! is compared with what the baseline approved for it, or with the defaults
//! ([`new_key_changes`]) when it knows nothing of it, and the settings outside the keys
//! with [`setting_changes`]. A removed key loosens nothing. A vault key that was not served
//! is not compared: its policy is bounded by the item, which the file cannot loosen.
//!
//! Nothing loosens: the file is loaded, as it always was. Something does: one dialog lists
//! every loosened key and setting and asks for one proof (see [`Proof`]); the text read
//! and shown is what is loaded on approval, and on anything else the configuration in force
//! stays. Like a policy edit, the reload is asked in the daemon's own dialog only: never a
//! client's terminal (a terminal approves nothing but the source of a vault, with the master
//! password of the vault that verified the baseline: see `vault::approve_source`), never the
//! window's trust or a burst. A change from the window's
//! Settings page is asked about the same way ([`approve_loosening`]).

use std::sync::PoisonError;

use chaveiro_core::audit::{AuditAction, AuditEvent};
use chaveiro_core::config::Config;
use chaveiro_core::config_loosening::{
    RELOAD_PURPOSE_PREFIX, SecuritySettings, SettingChange, new_key_changes, setting_changes,
};
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::policy_change::{PolicyChange, changes_line, policy_changes};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{ControlError, ErrorCode, Response};
use chaveiro_ssh::agent::{Judgement, KeyEntry, QuestionOutcome};
use chaveiro_ssh::key::UnlockError;

use crate::baseline::ComparedKeys;
use crate::control::{Caller, count, problems};
use crate::daemon::{DaemonState, OpenVault};
use crate::keys::in_configured_order;
use crate::policy_edit::shown_change;
use crate::vault::VaultState;
use crate::vault::commands::{judge_master_password, not_answered, record_question, vault_event};

/// A key the new configuration serves with a looser policy than the one in force.
struct LoosenedKey {
    /// The entry as the new configuration would serve it.
    entry: KeyEntry,
    /// True when it is not served now and the baseline does not know it: its changes count
    /// from the defaults.
    added: bool,
    /// True when the key is served now and a passphrase protects it there. Only such a
    /// key's passphrase proves anything: the new configuration is the very thing in
    /// doubt, and whoever wrote it may have added a key file with a passphrase of their
    /// own choosing.
    proves_by_passphrase: bool,
    /// All its changes, the loosening ones marked.
    changes: Vec<PolicyChange>,
}

/// What a configuration loosens compared with the one in force.
#[derive(Default)]
struct Loosening {
    keys: Vec<LoosenedKey>,
    /// Only the settings that loosen.
    settings: Vec<SettingChange>,
    /// Every key that was compared, those that loosen nothing included.
    compared: ComparedKeys,
}

impl Loosening {
    /// What `new` loosens against the keys served now and the configuration in effect.
    /// `prompter` says whether a prompter the file names counts: a reload's file may name
    /// one, a settings change never does.
    fn of(state: &DaemonState, new: &Config, prompter: PrompterCounts) -> Self {
        let served = state.agent.statuses();
        let entries = in_configured_order(new, state.keys_of(new).entries);
        let compared = ComparedKeys::of(&entries);
        let keys = entries
            .into_iter()
            .filter_map(|entry| {
                let policy = entry.policy_in_effect();
                let now =
                    served.iter().find(|key| key.public.fingerprint == entry.public.fingerprint);
                let (added, changes) = match now {
                    Some(now) => (false, policy_changes(&now.policy, &policy)),
                    // A vault key's policy is at most what its item carries, which only the
                    // vault can change.
                    None if entry.kind == prompt::KeySource::Vault => return None,
                    // A key file that was away: what was approved for it still counts.
                    None => match state.baseline.approved_policy(&entry.public.fingerprint) {
                        Some(approved) => (false, policy_changes(&approved, &policy)),
                        None => (true, new_key_changes(&policy)),
                    },
                };
                changes.iter().any(|change| change.loosens).then_some(LoosenedKey {
                    entry,
                    added,
                    proves_by_passphrase: now
                        .is_some_and(|now| now.protection == Protection::Passphrase),
                    changes,
                })
            })
            .collect();
        // A vault served before anyone approved it, held to the defaults at a start, is
        // not one the user approved: compared without it, it is asked about as added.
        let mut in_effect = state.config_in_effect();
        if let Some(approved) = state.baseline.approved_settings() {
            let served = SecuritySettings::of(&in_effect);
            in_effect.vaults.retain(|vault| approved.knows_vault(&vault.name, &served));
        }
        // So is a vault whose source no approved configuration names (#301): with no
        // baseline, a garbled or a forged one, the floor is the file itself, so a reload
        // that loosens nothing else would approve the source unasked, and seal it.
        // A baseline not verified yet is not taken at its word either: a forged one would
        // be approved, and sealed, by a reload that loosens nothing else.
        in_effect.vaults.retain(|vault| state.baseline.trusts(&vault.name, &vault.source));
        let mut settings: Vec<SettingChange> =
            setting_changes(&in_effect, new).into_iter().filter(|change| change.loosens).collect();
        if prompter == PrompterCounts::Yes {
            settings.extend(prompter_change(state, new));
        }
        Self { keys, settings, compared }
    }

    fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.settings.is_empty()
    }

    /// True when a vault key or a vault setting loosens, or a vault is added: settings
    /// under `[vault]` or a `[vaults.<name>]` table.
    fn touches_the_vault(&self) -> bool {
        self.keys.iter().any(|key| key.entry.kind == prompt::KeySource::Vault)
            || self.settings.iter().any(|change| {
                change.setting == "vault"
                    || change.setting.starts_with("vault.")
                    || change.setting.starts_with("vaults.")
            })
    }

    /// The names of the loosened keys, and `settings` when settings loosen, for the log.
    fn subject(&self) -> String {
        let mut names: Vec<&str> = self.keys.iter().map(|key| key.entry.name.as_str()).collect();
        if !self.settings.is_empty() {
            names.push("settings");
        }
        names.join(", ")
    }

    /// Every change as one line for the log, after `prefix`: `reload: work: gate confirm →
    /// none; …`.
    fn purpose(&self, prefix: &str) -> String {
        format!("{prefix}{}", self.lines().join("; "))
    }

    /// Every change the dialog lists, one line each: `work: gate confirm → none`, or
    /// `vaults.work none → https://vault.example.com` for a vault whose source is added.
    fn lines(&self) -> Vec<String> {
        let keys = self.keys.iter().map(|key| {
            let added = if key.added { " (new)" } else { "" };
            format!("{}{added}: {}", key.entry.name, changes_line(&key.changes))
        });
        keys.chain(self.settings.iter().map(ToString::to_string)).collect()
    }
}

/// A prompter the new file names that the user has not approved. It is a program that
/// answers every question of the agent, so a file that names one is what a program of the
/// user's would write to approve its own requests. Naming the bundled dialog, or the one
/// approved, asks nothing.
///
/// It takes effect at the next start only: the daemon keeps the dialog it started with.
/// Approving it is what lets the next start use it.
fn prompter_change(state: &DaemonState, new: &Config) -> Option<SettingChange> {
    let named = new.agent.prompter.as_ref()?;
    let approved = state.baseline.approved_prompter();
    (approved.as_ref() != Some(named)).then(|| SettingChange {
        setting: "agent.prompter".to_owned(),
        from: approved.unwrap_or_else(|| "the bundled dialog".to_owned()),
        to: named.clone(),
        loosens: true,
        whole: None,
    })
}

/// What the dialog of a loosening reload asks for. One secret, whatever the number of keys:
///
/// - the master password, when this device holds a vault account and the reload loosens a
///   vault key, a vault's setting, or a key file with a passphrase. It is the one secret
///   that stands for the user rather than for one key. With several vaults, that of the
///   default vault, or of the first one logged in;
/// - otherwise the passphrase of the first loosened key file that is served now with
///   one, named in the dialog. It is checked against the key as served, by fingerprint,
///   never against a file the new configuration points to;
/// - otherwise one click: nothing loosened is protected by a secret the agent already
///   knows to be the user's. A key the new configuration adds does not count, whatever
///   protects its file.
enum Proof<'a> {
    MasterPassword(&'a OpenVault),
    /// The passphrase of this loosened key, as the agent serves it now.
    Passphrase(&'a DaemonState, &'a LoosenedKey),
    Click,
}

impl<'a> Proof<'a> {
    fn for_reload(state: &'a DaemonState, loosening: &'a Loosening) -> Self {
        let passphrase_key = loosening.keys.iter().find(|key| key.proves_by_passphrase);
        let logged_in =
            |vault: &&OpenVault| !matches!(vault.service.state(), VaultState::LoggedOut { .. });
        let vault = state
            .default_vault()
            .filter(logged_in)
            .or_else(|| state.vaults().iter().find(logged_in));
        match (vault, passphrase_key) {
            (Some(vault), _) if loosening.touches_the_vault() || passphrase_key.is_some() => {
                Self::MasterPassword(vault)
            }
            (_, Some(key)) => Self::Passphrase(state, key),
            _ => Self::Click,
        }
    }

    const fn ask(&self) -> prompt::Ask {
        match self {
            Self::MasterPassword(_) => prompt::Ask::MasterPassword,
            Self::Passphrase(..) => prompt::Ask::Passphrase,
            Self::Click => prompt::Ask::Confirm,
        }
    }

    /// How the user approved, as the log names it.
    const fn approval(&self) -> &'static str {
        match self {
            Self::MasterPassword(_) => "master-password",
            Self::Passphrase(..) => "passphrase",
            Self::Click => "confirm",
        }
    }

    fn judge(&self, response: &prompt::PromptResponse) -> Judgement {
        match self {
            Self::MasterPassword(vault) => judge_master_password(vault, response),
            Self::Passphrase(state, key) => {
                let passphrase = response.secret.as_ref().map_or("", prompt::Secret::expose);
                // Checked against the key the agent serves, not the file the new
                // configuration names: that file may be a copy under another passphrase.
                match state.agent.check_key_secret(&key.entry.public.fingerprint, passphrase) {
                    Ok(()) => Judgement::Accept,
                    Err(UnlockError::WrongSecret | UnlockError::SecretRequired) => {
                        Judgement::Wrong(prompt::Rejection::WrongPassphrase.into())
                    }
                    Err(other) => Judgement::Stop(other.to_string()),
                }
            }
            Self::Click => Judgement::Accept,
        }
    }
}

/// Answers `reload`. It waits for a policy edit in progress, and an edit waits for it.
pub(crate) fn reload(state: &DaemonState, caller: &Caller<'_>) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let (config, text) = match state.read_configuration_again() {
        Ok(read) => read,
        Err(error) => {
            return Response::Error(ControlError::new(
                ErrorCode::InvalidConfiguration,
                format!("{error}\nThe daemon keeps the configuration it had."),
            ));
        }
    };
    let verdict = approve_loosening(state, caller, &config, PrompterCounts::Yes);
    let outcome = match &verdict {
        LooseningVerdict::Nothing(compared) => {
            return reloaded(state, caller, config, text, compared);
        }
        LooseningVerdict::Asked(asked) => {
            asked.record(state, caller, RELOAD_PURPOSE_PREFIX);
            // The text read and shown, not the file read again: it may have changed while
            // the dialog was open.
            if asked.accepted() {
                return reloaded(state, caller, config, text, verdict.compared());
            }
            asked.outcome.clone()
        }
    };
    let refused =
        not_answered("reload", "an approval of what it loosens", outcome, Prompter::Graphical);
    Response::Error(ControlError {
        message: format!(
            "{}\nThe agent keeps the configuration in force. {} still holds the edit: run \
             `chaveiro reload` to be asked again, or undo it.",
            refused.message,
            state.options.config_file.display()
        ),
        ..refused
    })
}

/// Whether [`Loosening::of`] counts a prompter the new file names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrompterCounts {
    /// A reload: the file is the user's to name one in.
    Yes,
    /// A settings change: it never names one, so whatever the file says of the prompter
    /// is what was there before, and not the change's to answer for.
    No,
}

/// What [`approve_loosening`] came to.
pub(crate) enum LooseningVerdict {
    /// The configuration loosens nothing: no dialog. Holds the keys compared, for the load
    /// that follows.
    Nothing(ComparedKeys),
    /// It loosens, and the dialog was asked.
    Asked(LooseningAsked),
}

impl LooseningVerdict {
    /// The keys compared, for the load that follows.
    pub(crate) const fn compared(&self) -> &ComparedKeys {
        match self {
            Self::Nothing(compared) => compared,
            Self::Asked(asked) => &asked.loosening.compared,
        }
    }
}

/// A dialog about what loosens, and how it ended. Nothing is recorded yet: a reload records
/// it at once, a settings change once it knows whether the file was written.
pub(crate) struct LooseningAsked {
    /// How the dialog ended.
    pub(crate) outcome: QuestionOutcome,
    /// How the user proved it was them, for the record when the dialog was accepted.
    pub(crate) approval: &'static str,
    /// The keys and `settings` that loosen, for the record's subject.
    pub(crate) subject: String,
    loosening: Loosening,
}

impl LooseningAsked {
    pub(crate) const fn accepted(&self) -> bool {
        matches!(self.outcome, QuestionOutcome::Accepted)
    }

    /// Every change the dialog listed, one line each, as [`Loosening::lines`] gives them.
    pub(crate) fn listed(&self) -> Vec<String> {
        self.loosening.lines()
    }

    /// Records the dialog as a reload does: the loosened changes after `purpose_prefix`,
    /// the approval when accepted, and why not otherwise.
    pub(crate) fn record(&self, state: &DaemonState, caller: &Caller<'_>, purpose_prefix: &str) {
        record_question(state, &self.outcome, |outcome| AuditEvent {
            purpose: Some(self.loosening.purpose(purpose_prefix)),
            approval: self.accepted().then(|| self.approval.to_owned()),
            ..vault_event(AuditAction::Policy, outcome, &self.subject, caller)
        });
    }
}

/// Whether the dialog [`approve_loosening`] would open for `config` approves with a click
/// alone: something loosens, and nothing the agent can check (a logged-in vault's master
/// password, a served key's passphrase) proves it is the user.
pub(crate) fn approves_with_a_click(
    state: &DaemonState,
    config: &Config,
    prompter: PrompterCounts,
) -> bool {
    let loosening = Loosening::of(state, config, prompter);
    !loosening.is_empty() && matches!(Proof::for_reload(state, &loosening), Proof::Click)
}

/// Asks about what `config` loosens against what is in force, as a reload does: one dialog,
/// one proof. A configuration that loosens nothing asks nothing. The caller holds
/// `state.policy_edit`, and records the outcome.
pub(crate) fn approve_loosening(
    state: &DaemonState,
    caller: &Caller<'_>,
    config: &Config,
    prompter: PrompterCounts,
) -> LooseningVerdict {
    ask_loosening(state, caller, config, prompter, Asking::Reload)
}

/// [`approve_loosening`] for the first vault of a configuration that names none: the same
/// question and proof, worded as the setup the user asked for and not as an edit of theirs.
pub(crate) fn approve_first_vault(
    state: &DaemonState,
    caller: &Caller<'_>,
    config: &Config,
) -> LooseningVerdict {
    ask_loosening(state, caller, config, PrompterCounts::No, Asking::FirstVault)
}

/// What the dialog of a loosening configuration is about.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asking {
    Reload,
    FirstVault,
}

fn ask_loosening(
    state: &DaemonState,
    caller: &Caller<'_>,
    config: &Config,
    prompter: PrompterCounts,
    asking: Asking,
) -> LooseningVerdict {
    let loosening = Loosening::of(state, config, prompter);
    if loosening.is_empty() {
        return LooseningVerdict::Nothing(loosening.compared);
    }
    let proof = Proof::for_reload(state, &loosening);
    let outcome = ask_about_reload(state, caller, &loosening, &proof, asking);
    LooseningVerdict::Asked(LooseningAsked {
        outcome,
        approval: proof.approval(),
        subject: loosening.subject(),
        loosening,
    })
}

fn reloaded(
    state: &DaemonState,
    caller: &Caller<'_>,
    config: Config,
    text: Option<String>,
    compared: &ComparedKeys,
) -> Response {
    let before = state.config_in_effect();
    let keys = state.load(config, text, compared);
    // A Touch ID key that takes the login password the file no longer allows is not kept.
    crate::settings_edit::withdraw_login_password_keys(state, caller, &before);
    let mut found = state.problems();
    found.extend(state.openssh.problem());
    Response::Reloaded { keys: count(keys), problems: problems(&found, Vec::new()) }
}

/// Asks, in the dialog only, to load a configuration that loosens what `loosening` lists.
fn ask_about_reload(
    state: &DaemonState,
    caller: &Caller<'_>,
    loosening: &Loosening,
    proof: &Proof<'_>,
    asking: Asking,
) -> QuestionOutcome {
    let asked_of = match proof {
        Proof::MasterPassword(vault) => Some(*vault),
        Proof::Passphrase(..) | Proof::Click => None,
    };
    let question = caller.question(
        proof.ask(),
        prompt::Subject::Configuration { path: state.options.config_file.display().to_string() },
        prompt::Action::ReloadConfiguration {
            keys: loosening
                .keys
                .iter()
                .map(|key| prompt::KeyPolicyChanges {
                    name: key.entry.name.clone(),
                    fingerprint: key.entry.public.fingerprint.clone(),
                    source: key.entry.kind,
                    added: key.added,
                    changes: key.changes.iter().map(shown_change).collect(),
                })
                .collect(),
            settings: loosening
                .settings
                .iter()
                .map(|change| prompt::PolicyChange {
                    setting: change.setting.to_owned(),
                    from: change.from.clone(),
                    to: change.to.clone(),
                    loosens: change.loosens,
                })
                .collect(),
            passphrase_of: match proof {
                Proof::Passphrase(_, key) => Some(key.entry.name.clone()),
                Proof::MasterPassword(_) | Proof::Click => None,
            },
            first_vault: asking == Asking::FirstVault,
        },
        asked_of.and_then(|vault| state.vault_name_for_dialog(vault)),
        // The password unlocks a locked vault.
        asked_of.and_then(|vault| vault.service.unapproved_source_for_unlock()),
    );
    // No terminal: a loosening reload is approved in the daemon's own dialog or not at all.
    // The one thing a terminal may approve is the source of a vault the baseline does not
    // name, and only on the master password of the vault that verified the baseline
    // (`crate::vault::approve_source`): a loosened gate, retention or origin has no such
    // proof to check, since a click or a typed word is all a program driving the control
    // socket needs to give.
    state.agent.ask_question(question, None, caller.hung_up, &mut |response| proof.judge(response))
}

#[cfg(test)]
mod tests;
