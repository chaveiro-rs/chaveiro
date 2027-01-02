// SPDX-License-Identifier: GPL-3.0-or-later

//! Locking the SSH keys, and unlocking one before it is used.

use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Retention;
use chaveiro_proto::{ControlError, ErrorCode, Response};
use chaveiro_ssh::agent::{KeyState, KeyUnlockRefusal, KeyUnlocked, LOCKED_BY_USER, Requester};

use super::{Caller, count, unknown_key};
use crate::daemon::{DaemonState, vault_command};
use crate::vault::commands;

pub(super) fn lock(state: &DaemonState, key: Option<&str>, caller: &Caller<'_>) -> Response {
    let served = state.served_keys();
    if let Some(name) = key
        && !served.all.iter().any(|served| served.name == name)
    {
        return Response::Error(unknown_key(&served.all, name));
    }
    let mut locked = state.agent.lock_recording(
        key,
        commands::caller_event(chaveiro_ssh::agent::lock_event(LOCKED_BY_USER), caller),
    );
    // A vault key is at hand exactly while its vault is unlocked, so locking one means
    // locking that vault, and with it the vault's other keys.
    for vault in state.vaults() {
        let asked_for_a_vault_key =
            served.of_vault(vault).any(|served| key.is_none_or(|name| served.name == name));
        if asked_for_a_vault_key && commands::lock_on_request(state, vault, caller) {
            locked += served
                .of_vault(vault)
                .filter(|served| matches!(served.state, KeyState::Unlocked { .. }))
                .count();
        }
    }
    Response::SshLocked { locked: count(locked) }
}

/// Answers `ssh-unlock`: asks for the passphrase of key `name` and keeps the key.
pub(super) fn unlock(
    state: &DaemonState,
    name: &str,
    keep_for: Option<&str>,
    caller: &Caller<'_>,
) -> Response {
    let wanted = match keep_for.map(str::parse::<Retention>) {
        None => None,
        Some(Ok(Retention::Never) | Err(_)) => {
            return Response::Error(ControlError::new(
                ErrorCode::Malformed,
                format!(
                    "(ssh unlock --for): expected a duration such as 15m or 8h, or session | \
                     received: {:?}",
                    keep_for.unwrap_or_default()
                ),
            ));
        }
        Some(Ok(wanted)) => Some(wanted),
    };
    // An unlock uses the lineage only for the pause after a refusal, which spares the
    // window: see `Caller::asker`.
    let requester = Requester {
        lineage: caller.asker().and(caller.requester.lineage.clone()),
        ..caller.requester.clone()
    };
    match state.agent.unlock_key(name, wanted, &requester, caller.terminal, caller.hung_up) {
        Ok(KeyUnlocked::Now(kept)) => Response::SshUnlocked {
            key: name.to_owned(),
            already: false,
            remaining_seconds: match kept {
                Retention::Never => Some(0),
                Retention::For(duration) => Some(duration.as_secs()),
                Retention::Session => None,
            },
        },
        Ok(KeyUnlocked::Already { remaining }) => Response::SshUnlocked {
            key: name.to_owned(),
            already: true,
            remaining_seconds: remaining.map(|remaining| remaining.as_secs()),
        },
        Err(refusal) => Response::Error(unlock_refused(state, name, refusal, caller)),
    }
}

/// Why `ssh-unlock` of key `name` did not unlock it, with what to do instead.
fn unlock_refused(
    state: &DaemonState,
    name: &str,
    refusal: KeyUnlockRefusal,
    caller: &Caller<'_>,
) -> ControlError {
    let served = state.agent.statuses();
    let policy = served.iter().find(|served| served.name == name).map(|served| &served.policy);
    let place = match state.agent.prompter_with(caller.terminal) {
        Prompter::Terminal => "in the terminal",
        Prompter::Graphical | Prompter::Unavailable => "in the dialog",
    };
    let operation = format!("(ssh unlock {name:?})");
    let reason = refusal.audit_reason();
    let (code, message) = match refusal {
        KeyUnlockRefusal::UnknownKey => return unknown_key(&served, name),
        KeyUnlockRefusal::VaultKey => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file | received: a vault key, which unlocks with \
                 the vault: run {}",
                served
                    .iter()
                    .find(|served| served.name == name)
                    .and_then(|served| state.vault_of_key(&served.public.fingerprint))
                    .map_or_else(|| vault_command(None, "unlock"), |vault| vault.command("unlock"))
            ),
        ),
        KeyUnlockRefusal::Unprotected => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file with a passphrase | received: one without, \
                 which needs no unlock"
            ),
        ),
        KeyUnlockRefusal::OnDevice => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key file with a passphrase | received: a key its \
                 device keeps, which signs on the device and needs no unlock"
            ),
        ),
        KeyUnlockRefusal::RetainsNothing => {
            let received = match policy {
                Some(policy) if policy.gate.retypes_secret() => {
                    format!("gate = {:?}", policy.gate.as_str())
                }
                _ => "max_retain = \"never\"".to_owned(),
            };
            (
                ErrorCode::NotAllowed,
                format!(
                    "{operation}: expected a key its policy keeps unlocked | received: \
                     {received}, so each signature asks for the passphrase"
                ),
            )
        }
        KeyUnlockRefusal::GuiOnly => (
            ErrorCode::NotAllowed,
            format!(
                "{operation}: expected a key that may be asked for in a terminal | received: \
                 prompt = gui-only; unlock it from a graphical session"
            ),
        ),
        KeyUnlockRefusal::NoPrompter => (
            ErrorCode::NotApproved,
            format!(
                "{operation}: expected the passphrase in the dialog or the terminal | \
                 received: no way to ask: no dialog can open, and the client offered no \
                 terminal"
            ),
        ),
        KeyUnlockRefusal::RecentlyDenied => (
            ErrorCode::NotApproved,
            format!(
                "{operation}: expected the passphrase {place} | received: no dialog, as the \
                 same unlock was refused a moment ago; wait a few seconds before asking again"
            ),
        ),
        KeyUnlockRefusal::NotApproved(reason) => {
            let received = match reason {
                "user-denied" if place == "in the terminal" => "it was refused",
                "user-denied" => "the dialog was denied",
                "too-many-attempts" => "a wrong one too many times",
                "timeout" => "no answer in time",
                "cancelled" => "the request was withdrawn",
                other => other,
            };
            (
                ErrorCode::NotApproved,
                format!("{operation}: expected the passphrase {place} | received: {received}"),
            )
        }
        KeyUnlockRefusal::LockedMeanwhile => (
            ErrorCode::NotApproved,
            format!(
                "{operation}: expected the key kept unlocked | received: a lock while the \
                 passphrase was checked, so the key stays locked; run the command again"
            ),
        ),
        KeyUnlockRefusal::NotKept => (
            ErrorCode::Failed,
            format!(
                "{operation}: expected the key kept unlocked | received: still locked, as a \
                 reload changed it while you were asked or it could not be sealed in memory; \
                 run the command again"
            ),
        ),
        KeyUnlockRefusal::Failed(reason) => (
            ErrorCode::Failed,
            format!("{operation}: expected the key unlocked | received: {reason}"),
        ),
    };
    ControlError::new(code, message).with_reason(reason)
}

#[cfg(test)]
mod tests;
