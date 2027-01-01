// SPDX-License-Identifier: GPL-3.0-or-later

//! Opening the vault: unlocking, logging in and quick unlock.

use std::io::{Read, Write};

use chaveiro_i18n::tr;
use chaveiro_proto::{Client, Request, Response, VaultQuickUnlock, VaultState, VaultStatus};
use zeroize::Zeroizing;

use super::{Failure, TerminalAnswerer, send, the_dialog_asks};
use crate::api_key_input::ApiKeyInput;
use crate::offers::VaultOffers;
use crate::render;

/// What `chaveiro vault unlock` says while the agent's dialog is open: the dialog may be
/// behind other windows, and the command would look stuck.
#[must_use]
pub fn unlock_notice() -> &'static str {
    tr!("Type the master password in the chaveiro dialog.")
}

/// What `chaveiro vault login` says while the agent's dialogs are open.
#[must_use]
pub fn login_notice() -> &'static str {
    tr!("Type the master password in the chaveiro dialog. It asks for a code next if the account \
         needs one.")
}

/// What `chaveiro vault login --sso` says while the browser and the agent's dialogs are
/// open.
#[must_use]
pub fn sso_login_notice() -> &'static str {
    tr!("Sign in in the web browser the agent opens, then type the master password in the \
         chaveiro dialog.")
}

/// [`sso_login_notice`] for a master password typed at the terminal.
#[must_use]
pub fn sso_terminal_login_notice() -> &'static str {
    tr!("Sign in in the web browser the agent opens.")
}

/// How the vault is.
pub(super) fn vault_status<S: Read + Write>(
    client: &mut Client<S>,
) -> Result<VaultStatus, Failure> {
    match client.call(&Request::VaultStatus)? {
        Response::Vault(vault) => Ok(vault),
        _ => Err(Failure::UnexpectedAnswer { request: "vault-status" }),
    }
}

/// Asks the daemon how the vault is, and when it is locked tells the user that the
/// request about to be sent opens the dialog for the master password.
pub(super) fn announce_a_locked_vault<S: Read + Write>(
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    offers_terminal: bool,
) -> Result<VaultStatus, Failure> {
    let vault = vault_status(client)?;
    if vault.state == VaultState::Locked && the_dialog_asks(client, offers_terminal)? {
        notice(unlock_notice());
    }
    Ok(vault)
}

/// What `chaveiro vault login --api-key` says while the agent's dialog is open.
#[must_use]
pub fn api_key_login_notice() -> &'static str {
    tr!("Once the server takes the key, type the master password in the chaveiro dialog.")
}

/// Carries out `chaveiro vault login --api-key`: asks the daemon whether a login is due,
/// and only then calls `read_key` for the key and sends it. The answer and the rest work
/// as in [`execute`](super::execute).
///
/// # Errors
/// [`Failure::ApiKeyInput`] when `read_key` fails; otherwise as [`execute`](super::execute).
pub fn login_with_api_key<S: Read + Write + Sync>(
    client: &mut Client<S>,
    accept_kdf_change: bool,
    read_key: &mut dyn FnMut() -> Result<ApiKeyInput, String>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let vault = vault_status(client)?;
    // Nothing is read for a vault without an account: the key would be typed for a refusal.
    if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    // Nothing is read while the session holds: the key would only be typed for nothing.
    if vault.state != VaultState::LoggedOut && !vault.login_required {
        return Ok(Zeroizing::new(render::vault_logged_in(&vault, false, client.named_vault())));
    }
    let ApiKeyInput { client_id, client_secret } = read_key().map_err(Failure::ApiKeyInput)?;
    if the_dialog_asks(client, terminal.is_some())? {
        notice(api_key_login_notice());
    }
    let request = Request::VaultLoginApiKey { client_id, client_secret, accept_kdf_change };
    match send(client, &request, terminal)? {
        Response::Vault(vault) => {
            Ok(Zeroizing::new(render::vault_logged_in(&vault, true, client.named_vault())))
        }
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

/// What `chaveiro vault quick-unlock enable` says while the agent's dialog is open.
#[must_use]
pub fn quick_unlock_notice() -> &'static str {
    use chaveiro_core::quick_unlock::Mechanism;
    match Mechanism::of_this_system() {
        Mechanism::TouchId => {
            tr!("Type the master password in the chaveiro dialog, then touch the Touch ID sensor.")
        }
        Mechanism::WindowsHello => {
            tr!("Type the master password in the chaveiro dialog, then pass Windows Hello.")
        }
        Mechanism::TpmPin => {
            tr!("Choose a PIN in the chaveiro dialog, typed twice, then type the master password.")
        }
    }
}

/// Turns quick unlock on: fails early for a vault that does not offer it, reads what the
/// agent holds, fails early where Windows Hello cannot run, has `confirm` show the warning and ask (`--yes` answers for it), then sends
/// the request, whose dialog asks for the master password.
///
/// # Errors
///
/// See [`Failure`]; a refusal at the terminal is [`Failure::QuickUnlockNotAsked`] and sends
/// nothing.
pub fn enable_quick_unlock<S: Read + Write + Sync>(
    client: &mut Client<S>,
    confirm: &mut dyn FnMut(&VaultQuickUnlock) -> Result<bool, String>,
    notice: &mut dyn FnMut(&str),
) -> Result<Zeroizing<String>, Failure> {
    // Before the question at the terminal: a source that cannot seal its key would refuse
    // the answer.
    let vault = vault_status(client)?;
    if let Some(refusal) = VaultOffers::of(&vault).quick_unlock_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    let held = match send(client, &Request::VaultQuickUnlockStatus, None)? {
        Response::VaultQuickUnlock(held) => held,
        _ => return Err(Failure::UnexpectedAnswer { request: "vault-quick-unlock-status" }),
    };
    if let Some(reason) = &held.unavailable {
        return Err(Failure::QuickUnlockNotAsked(format!(
            "(quick unlock): expected {} ready to use | received: {reason}",
            chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
        )));
    }
    if !confirm(&held).map_err(Failure::QuickUnlockNotAsked)? {
        return Err(Failure::QuickUnlockNotAsked(
            "(quick unlock): expected a yes to turn it on | received: no; nothing changed"
                .to_owned(),
        ));
    }
    notice(quick_unlock_notice());
    match send(client, &Request::VaultQuickUnlockEnable, None)? {
        Response::VaultQuickUnlock(held) => Ok(Zeroizing::new(render::quick_unlock_enabled(&held))),
        _ => Err(Failure::UnexpectedAnswer { request: "vault-quick-unlock-enable" }),
    }
}

#[cfg(test)]
mod tests;
