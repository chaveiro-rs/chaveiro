// SPDX-License-Identifier: GPL-3.0-or-later

//! What an older agent cannot do, told from the capabilities it lists, before anything is
//! typed or sent.

use std::io::{Read, Write};

use chaveiro_proto::{Client, ControlError, DaemonStatus, ErrorCode, capability};

use super::{Failure, daemon_status};

/// Refuses `--field-order` before anything is typed when the agent does not list
/// [`capability::FIELD_ORDER`]: an older agent would save the rest of the edit and leave
/// the order as it was, without a word.
pub(super) fn check_orders_fields<S: Read + Write>(client: &mut Client<S>) -> Result<(), Failure> {
    check_agent_lists(client, "--field-order", capability::FIELD_ORDER, "the order")
}

/// Refuses `--folder` and `--no-folder` before anything is typed when the agent does not
/// list [`capability::FOLDER`]: an older agent would save the item where it was.
pub(super) fn check_takes_folders<S: Read + Write>(client: &mut Client<S>) -> Result<(), Failure> {
    check_agent_lists(client, "--folder", capability::FOLDER, "the folder")
}

/// Refuses `ssh new --folder` and `ssh import --folder` before anything is typed when the
/// agent does not list [`capability::NEW_KEY_FOLDER`]: an older agent would save the key in
/// no folder. [`capability::FOLDER`] is not enough, as an agent with it only files the
/// items `vault add` and `vault edit` write.
pub(super) fn check_new_key_takes_folders<S: Read + Write>(
    client: &mut Client<S>,
) -> Result<(), Failure> {
    check_agent_lists(client, "--folder", capability::NEW_KEY_FOLDER, "the folder")
}

/// Whether the agent lists `capability`.
pub(super) fn lists(status: &DaemonStatus, capability: &str) -> bool {
    status.capabilities.iter().flatten().any(|name| name == capability)
}

/// The refusal of `option` for an agent that does not list `capability`; `because` says
/// what that comes to.
fn does_not_list(option: &str, capability: &str, because: &str) -> Failure {
    Failure::OlderAgent(ControlError::new(
        ErrorCode::UnknownRequest,
        format!(
            "({option}): expected an agent that lists {capability} | received: one that does \
             not{because}; nothing was sent"
        ),
    ))
}

/// Refuses `option` before anything is typed when the agent does not list `request`: an
/// agent older than `since` does not know it.
pub(super) fn check_knows_request<S: Read + Write>(
    client: &mut Client<S>,
    option: &str,
    request: &str,
    since: &str,
) -> Result<(), Failure> {
    let status = daemon_status(client)?;
    if lists(&status, request) {
        return Ok(());
    }
    Err(does_not_list(option, request, &format!(", older than {since}")))
}

/// Refuses `option` unless the agent lists `capability`; an agent without it would save
/// the write without `dropped`.
fn check_agent_lists<S: Read + Write>(
    client: &mut Client<S>,
    option: &str,
    capability: &str,
    dropped: &str,
) -> Result<(), Failure> {
    let status = daemon_status(client)?;
    if lists(&status, capability) {
        return Ok(());
    }
    let without = format!(", which would save the item without {dropped}");
    Err(does_not_list(option, capability, &without))
}

/// The name of the vault an agent older than [`capability::VAULT_NAMES`] has: the one
/// `[vault]` reads as.
const OLDER_AGENTS_VAULT: &str = "default";

/// Names `vault`, the one `--vault` gave, in every request `client` sends from now on.
/// An agent that does not list [`capability::VAULT_NAMES`] ignores the name and answers
/// for its one vault, so it is refused before any vault request is sent, unless the name
/// is that vault's.
///
/// # Errors
///
/// [`Failure::OlderAgent`] for such an agent and another name; the status could not be
/// read.
pub fn name_the_vault<S: Read + Write>(
    client: &mut Client<S>,
    vault: Option<&str>,
) -> Result<(), Failure> {
    let Some(vault) = vault else {
        return Ok(());
    };
    let status = daemon_status(client)?;
    if lists(&status, capability::VAULT_NAMES) {
        client.name_vault(Some(vault.to_owned()));
        return Ok(());
    }
    if vault == OLDER_AGENTS_VAULT {
        return Ok(());
    }
    Err(does_not_list(
        &format!("--vault {vault:?}"),
        capability::VAULT_NAMES,
        &format!(", which serves one vault, called {OLDER_AGENTS_VAULT:?}"),
    ))
}

#[cfg(test)]
mod tests;
