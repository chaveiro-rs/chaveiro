// SPDX-License-Identifier: GPL-3.0-or-later

//! Answers `settings` and `settings-set`: the settings outside the keys, as the window's
//! Settings page shows and changes them.
//!
//! The daemon does the whole edit, as for a policy edit: it writes the change into the file
//! it loaded, keeping comments and layout ([`rewrite_settings`]), and loads what it wrote.
//! What the new file loosens is found and asked about exactly as for a reload
//! ([`crate::reload_approval::approve_loosening`]): a longer timer, a lock event turned off, a
//! weaker gate open the reload's dialog, in the daemon's own dialog only, and are recorded
//! as `policy`. A change that loosens nothing is written at once and recorded too.

use std::sync::PoisonError;

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::config::{Config, UpdateChannel, VaultSource};
use chaveiro_core::config_loosening::{SETTINGS_PURPOSE_PREFIX, setting_changes};
use chaveiro_core::duration::format_duration;
use chaveiro_core::engine::Prompter;
use chaveiro_core::quick_unlock::Mechanism;
use chaveiro_core::settings_edit::{
    SettingEdit, SettingValue, SettingsEditError, SettingsRewrite, file_names_setting,
    rewrite_settings,
};
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_proto::{
    ConfigSettings, ControlError, ErrorCode, Response, SOURCES_UNAPPROVED_REASON, SettingsAgent,
    SettingsUpdate, SettingsVault, SettingsWindow, VaultKind,
};

use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::policy_edit::LoadedFile;
use crate::reload_approval::{
    LooseningVerdict, PrompterCounts, approve_loosening, approves_with_a_click,
};
use crate::vault::commands::{
    audit_outcome_of, disable_quick_unlock, enable_quick_unlock, not_answered,
    quick_unlock_status_of, vault_event,
};

/// The one setting whose default depends on the version, so whether the file writes it is
/// part of what it says.
const CHANNEL: &str = "update.channel";

/// Answers `settings`: the configuration in force.
pub(crate) fn settings(state: &DaemonState) -> Response {
    Response::Settings(Box::new(settings_of(state)))
}

/// The settings of the configuration in force, as the window shows them.
pub(crate) fn settings_of(state: &DaemonState) -> ConfigSettings {
    let config = state.config_in_effect();
    ConfigSettings {
        config_file: state.options.config_file.display().to_string(),
        agent: SettingsAgent {
            prompt_timeout: format_duration(config.agent.prompt_timeout),
            burst: format_duration(config.agent.burst),
            language: config.agent.language.map(|language| language.tag().to_owned()),
            allow_screen_capture: config.agent.allow_screen_capture,
            prompter: config.agent.prompter.clone(),
        },
        window: SettingsWindow {
            tray: config.window.tray,
            start_in_tray: config.window.start_in_tray,
            shortcut: config.window.shortcut.map(|shortcut| shortcut.to_string()),
            auto_type: Some(config.window.auto_type),
        },
        update: Some(SettingsUpdate {
            check: config.update.check,
            channel: state
                .config_text()
                .is_some_and(|text| file_names_setting(&text, CHANNEL))
                .then(|| config.update.channel.as_str().to_owned()),
            default_channel: UpdateChannel::OF_THIS_BUILD.as_str().to_owned(),
            install: config.update.install.as_str().to_owned(),
        }),
        vaults: config
            .vaults
            .iter()
            .map(|vault| SettingsVault {
                name: vault.name.clone(),
                table: vault.table.clone(),
                kind: match vault.source {
                    VaultSource::Bitwarden { .. } => VaultKind::Bitwarden,
                    VaultSource::KeePass { .. } => VaultKind::Keepass,
                },
                source: vault.source.label().to_owned(),
                email: vault.source.email().map(str::to_owned),
                lock_after: vault.lock_after.map_or_else(|| "never".to_owned(), format_duration),
                relock_on: vault.relock_on.iter().map(ToString::to_string).collect(),
                cli_gate: vault.cli_gate.to_string(),
                clipboard_clear: format_duration(vault.clipboard_clear),
                sync_interval: format_duration(vault.sync_interval),
                quick_unlock_max_age: format_duration(vault.quick_unlock_max_age),
                quick_unlock_after_restart: vault.quick_unlock_after_restart,
                quick_unlock_login_password: vault.quick_unlock_login_password,
            })
            .collect(),
    }
}

/// The reason a vault of `config` that `in_effect` did not ask for the Mac's login password
/// now does, when its quick unlock system has no such choice. The page shows the row on a Mac
/// only; this is the agent's own check, for a client that sends the setting anyway.
fn login_password_refusal(
    state: &DaemonState,
    in_effect: &Config,
    config: &Config,
) -> Option<String> {
    config.vaults.iter().find_map(|vault| {
        let was =
            in_effect.vault(&vault.name).is_some_and(|before| before.quick_unlock_login_password);
        if !vault.quick_unlock_login_password || was {
            return None;
        }
        let mechanism = state
            .vault_for(Some(&vault.name))
            .map_or_else(|_| Mechanism::of_this_system(), |open| open.quick_unlock.mechanism());
        chaveiro_core::quick_unlock::login_password_refusal(mechanism)
            .map(|reason| format!("(vault {}): {reason}", vault.table))
    })
}

/// Makes the Touch ID key of each vault whose `quick_unlock_login_password` changed match
/// the setting, now that the new one is in force: turning quick unlock on again makes a new
/// key with the new access control, writes its envelope, and only then drops the old one
/// (the staged keys of [`crate::vault::touch_id`]), so a cancelled dialog or a failed
/// write leaves the old key working.
///
/// A vault that is locked cannot take the password the new envelope needs, and one whose
/// dialog was cancelled keeps its old key. That is harmless when the setting was turned on:
/// the old key is the stricter one, and the status says the key differs from the setting.
/// When the setting was turned off, the old key is the looser one, and the user just refused
/// what it allows: quick unlock is turned off instead, and the next time it is turned on it
/// is made without the login password. So is it when the keys cannot be shown to refuse the
/// login password (their status or material cannot be read): turning off only takes a way
/// in away.
fn match_keys_to_settings(
    state: &DaemonState,
    caller: &Caller<'_>,
    in_effect: &Config,
    config: &Config,
) {
    for vault in &config.vaults {
        let wanted = vault.quick_unlock_login_password;
        let changed = in_effect
            .vault(&vault.name)
            .is_some_and(|before| before.quick_unlock_login_password != wanted);
        if !changed {
            continue;
        }
        // Without an open vault there is no key of the daemon's to change.
        let Ok(open) = state.vault_for(Some(&vault.name)) else { continue };
        if open.quick_unlock.mechanism() != Mechanism::TouchId {
            continue;
        }
        if keys_match(state, open, wanted) {
            continue;
        }
        let for_this_vault = Caller { vault: Some(&vault.name), ..*caller };
        let re_enrolled = open.service.state().is_unlocked()
            && enable_quick_unlock(state, &for_this_vault).is_ok();
        if !wanted && !(re_enrolled && keys_match(state, open, false)) {
            let _ = disable_quick_unlock(state, &for_this_vault);
        }
    }
}

/// Whether the Touch ID keys of `open` are shown to agree with `wanted`: quick unlock is off,
/// or every key kept was made taking the login password exactly when `wanted` says. A status
/// or key material that cannot be read shows nothing.
fn keys_match(state: &DaemonState, open: &OpenVault, wanted: bool) -> bool {
    quick_unlock_status_of(state, open)
        .is_ok_and(|held| !held.enabled || held.key_login_password == Some(wanted))
}

/// After a reload, turns quick unlock off for each Touch ID vault whose configuration in
/// effect does not ask for the login password while a key it keeps takes it, or, when the
/// reload is what turned the setting off (`before` asked for it), while its keys cannot be
/// shown to refuse it. A hand edit that turned the setting off is a refusal of what that key
/// allows, as it is from the settings page. No dialog: nothing is made, a way in is only
/// taken away. The setting turned on by hand changes nothing until quick unlock is turned on
/// again, which the status says.
pub(crate) fn withdraw_login_password_keys(
    state: &DaemonState,
    caller: &Caller<'_>,
    before: &Config,
) {
    for vault in &state.config_in_effect().vaults {
        if vault.quick_unlock_login_password {
            continue;
        }
        let Ok(open) = state.vault_for(Some(&vault.name)) else { continue };
        if open.quick_unlock.mechanism() != Mechanism::TouchId {
            continue;
        }
        let turned_off =
            before.vault(&vault.name).is_some_and(|was| was.quick_unlock_login_password);
        let withdraw = if turned_off {
            !keys_match(state, open, false)
        } else {
            quick_unlock_status_of(state, open)
                .is_ok_and(|held| held.enabled && held.key_login_password == Some(true))
        };
        if withdraw {
            let _ = disable_quick_unlock(state, &Caller { vault: Some(&vault.name), ..*caller });
        }
    }
}

/// An edit that did not happen.
pub(crate) fn refused(code: ErrorCode, reason: &str, message: String) -> Response {
    Response::Error(ControlError::new(code, message).with_reason(reason))
}

/// Answers `settings-set`. One edit, policy edit or reload runs at a time.
pub(crate) fn set_settings(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &[chaveiro_proto::SettingEdit],
) -> Response {
    let _one_at_a_time = state.policy_edit.lock().unwrap_or_else(PoisonError::into_inner);
    let loaded = match LoadedFile::checked(state, config_file(state), "change the settings again") {
        Ok(loaded) => loaded,
        Err(refused) => return Response::Error(refused.error),
    };
    let path = &loaded.path;
    let edits: Vec<SettingEdit> = wanted.iter().map(core_edit).collect();
    let rewrite = match rewrite_settings(loaded.text(), &edits) {
        Ok(rewrite) => rewrite,
        Err(error) => {
            let (code, reason) = match &error {
                SettingsEditError::NotEditable(_) => (ErrorCode::NotAllowed, "not-editable"),
                SettingsEditError::NoSuchVault(_) => (ErrorCode::NoVault, "no-vault"),
                SettingsEditError::VaultAlreadyNamed => (ErrorCode::NotAllowed, "vault-exists"),
                SettingsEditError::InvalidBefore(_)
                | SettingsEditError::WrongKind { .. }
                | SettingsEditError::InvalidAfter(_) => {
                    (ErrorCode::InvalidConfiguration, "invalid-setting")
                }
            };
            return refused(code, reason, error.to_string());
        }
    };
    let in_effect = state.config_in_effect();
    let mut changes = changes_between(&in_effect, &rewrite.config);
    changes.extend(channel_pin_change(loaded.text(), &rewrite, &in_effect));
    if changes.is_empty() {
        return Response::SettingsSet { settings: Box::new(settings_of(state)), changes };
    }
    if let Some(reason) = login_password_refusal(state, &in_effect, &rewrite.config) {
        return refused(ErrorCode::NotAllowed, "login-password-unsupported", reason);
    }

    // A settings change never names a prompter: one the file already names, unapproved
    // before the first unlock, is not this change's to answer for.
    // Each vault whose source no checked baseline or approved dialog vouches for is listed
    // in the dialog as added (see `Loosening::of`). The dialog approved, that is the user
    // approving its source, as for a reload; never without it.
    let untrusted: Vec<(String, String)> = rewrite
        .config
        .vaults
        .iter()
        .filter(|vault| !state.baseline.trusts(&vault.name, &vault.source))
        .map(|vault| (vault.name.clone(), vault.source.identity()))
        .collect();
    // A save is quick to make: one that would trust a source on a click alone is refused,
    // and the source is approved with a proof, or by a reload, which shows the whole file.
    if !untrusted.is_empty() && approves_with_a_click(state, &rewrite.config, PrompterCounts::No) {
        let names: Vec<&str> = untrusted.iter().map(|(name, _)| name.as_str()).collect();
        record_settings(
            state,
            caller,
            &changes,
            AuditOutcome::Refused,
            None,
            Some(SOURCES_UNAPPROVED_REASON),
        );
        return refused(
            ErrorCode::NotAllowed,
            SOURCES_UNAPPROVED_REASON,
            format!(
                "(vault {}): expected a source you approved, or a password to approve it with \
                 | received: a source no approved configuration names, and only a click to \
                 approve it; nothing was written. Unlock or log in to the vault first, or \
                 approve it with `chaveiro reload`, then change the settings again",
                names.join(", ")
            ),
        );
    }
    // The record lists every change the page made and every row the dialog listed: a vault
    // whose source the dialog approves is one of those.
    let mut lines = changes.clone();
    let approval = match approve_loosening(state, caller, &rewrite.config, PrompterCounts::No) {
        LooseningVerdict::Nothing => None,
        LooseningVerdict::Asked(asked) => {
            for line in asked.listed() {
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
            if !asked.accepted() {
                if asked.outcome.is_worth_recording() {
                    record_settings(
                        state,
                        caller,
                        &lines,
                        audit_outcome_of(&asked.outcome),
                        None,
                        asked.outcome.audit_reason(),
                    );
                }
                let refused = not_answered(
                    "settings",
                    "an approval of what it loosens",
                    asked.outcome,
                    Prompter::Graphical,
                );
                return Response::Error(ControlError {
                    message: format!("{}\nNothing was written.", refused.message),
                    ..refused
                });
            }
            Some(asked.approval)
        }
    };

    // The dialog may have stayed open a while: the file is checked again just before it is
    // replaced. Each way out is recorded once, with what became of the change.
    if !loaded.is_unchanged().unwrap_or(false) {
        record_settings(
            state,
            caller,
            &lines,
            AuditOutcome::Refused,
            approval,
            Some("config-changed"),
        );
        return refused(
            ErrorCode::Failed,
            "config-changed",
            format!(
                "({path}): expected the configuration the agent loaded | received: a file \
                 edited while the dialog was open; nothing was written"
            ),
        );
    }
    if let Err(error) = loaded.file.replace(&rewrite.text) {
        record_settings(
            state,
            caller,
            &lines,
            AuditOutcome::Failed,
            approval,
            Some("config-unwritable"),
        );
        return refused(
            ErrorCode::Failed,
            "config-unwritable",
            format!("({path}): expected the configuration written | received: {error}"),
        );
    }
    record_settings(state, caller, &lines, AuditOutcome::Allowed, approval, None);
    if approval.is_some() {
        for (name, identity) in &untrusted {
            state.baseline.approve_source(name, identity);
        }
    }
    // The text approved and written is what is loaded, not the file read again.
    state.load_compared(rewrite.config.clone(), Some(rewrite.text));
    // Last, once the file and the settings in force say the new value: the dialog this opens
    // reads them.
    match_keys_to_settings(state, caller, &in_effect, &rewrite.config);
    Response::SettingsSet { settings: Box::new(settings_of(state)), changes }
}

/// How a test puts the configuration file in place.
#[cfg(test)]
type Rename = fn(&std::path::Path, &std::path::Path) -> std::io::Result<()>;

#[cfg(test)]
thread_local! {
    /// What puts the file in place in this thread's tests, when one makes the write fail.
    pub(crate) static TEST_RENAME: std::cell::Cell<Option<Rename>> =
        const { std::cell::Cell::new(None) };
}

/// The configuration file the agent loaded.
pub(crate) fn config_file(state: &DaemonState) -> ConfigFile {
    let file = ConfigFile::new(&state.options.config_file);
    #[cfg(test)]
    if let Some(rename) = TEST_RENAME.get() {
        return file.with_rename(rename);
    }
    file
}

/// Records a settings change once, with every setting it changed (what loosened and what
/// did not), how it was approved, and why it was not written when it was not. The log then
/// holds every change of the file the agent made, as it does for a policy edit.
pub(crate) fn record_settings(
    state: &DaemonState,
    caller: &Caller<'_>,
    changes: &[String],
    outcome: AuditOutcome,
    approval: Option<&str>,
    reason: Option<&str>,
) {
    state.audit.record(AuditEvent {
        purpose: Some(format!("{SETTINGS_PURPOSE_PREFIX}{}", changes.join("; "))),
        approval: approval.map(str::to_owned),
        reason: reason.map(str::to_owned),
        ..vault_event(AuditAction::Policy, outcome, "settings", caller)
    });
}

/// Every setting the page can change that differs from `old` to `new`, one line each in
/// the form of a reload's changes: `vault.lock_after 15m → 5m`. The ones a reload compares
/// come first, in its order; then those that loosen nothing in any direction.
fn changes_between(old: &Config, new: &Config) -> Vec<String> {
    let mut lines: Vec<String> =
        setting_changes(old, new).iter().map(ToString::to_string).collect();
    let mut push = |setting: String, from: String, to: String| {
        if from != to {
            lines.push(format!("{setting} {from} → {to}"));
        }
    };
    let language = |config: &Config| {
        config.agent.language.map_or_else(|| "system".to_owned(), |l| l.tag().to_owned())
    };
    push(
        "agent.prompt_timeout".to_owned(),
        format_duration(old.agent.prompt_timeout),
        format_duration(new.agent.prompt_timeout),
    );
    push("agent.language".to_owned(), language(old), language(new));
    push("window.tray".to_owned(), old.window.tray.to_string(), new.window.tray.to_string());
    push(
        "window.start_in_tray".to_owned(),
        old.window.start_in_tray.to_string(),
        new.window.start_in_tray.to_string(),
    );
    let shortcut = |config: &Config| {
        config.window.shortcut.map_or_else(|| "off".to_owned(), |shortcut| shortcut.to_string())
    };
    push("window.shortcut".to_owned(), shortcut(old), shortcut(new));
    for vault in &new.vaults {
        if let Some(before) = old.vault(&vault.name) {
            push(
                format!("{}.sync_interval", vault.table),
                format_duration(before.sync_interval),
                format_duration(vault.sync_interval),
            );
        }
    }
    lines
}

/// The line for a channel that is written or removed while the one in force stays the same,
/// as when a pre-release's user writes `beta` to keep it after the release that ends the
/// series. A change of the channel itself is a line of [`changes_between`].
fn channel_pin_change(
    before: &str,
    rewrite: &SettingsRewrite,
    in_effect: &Config,
) -> Option<String> {
    let channel = rewrite.config.update.channel;
    let (was, is) =
        (file_names_setting(before, CHANNEL), file_names_setting(&rewrite.text, CHANNEL));
    if was == is || channel != in_effect.update.channel {
        return None;
    }
    let words = |named| if named { channel.as_str() } else { "default" };
    Some(format!("{CHANNEL} {} → {}", words(was), words(is)))
}

/// `wanted` as the configuration editor takes it.
fn core_edit(wanted: &chaveiro_proto::SettingEdit) -> SettingEdit {
    let value = match &wanted.value {
        None => SettingValue::Default,
        Some(chaveiro_proto::SettingValue::Flag(flag)) => SettingValue::Flag(*flag),
        Some(chaveiro_proto::SettingValue::Text(text)) => SettingValue::Text(text.clone()),
        Some(chaveiro_proto::SettingValue::List(items)) => SettingValue::Events(items.clone()),
    };
    SettingEdit { setting: wanted.setting.clone(), value }
}

#[cfg(test)]
mod tests;
