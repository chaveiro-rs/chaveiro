// SPDX-License-Identifier: GPL-3.0-or-later

//! KeePass databases: `vault keepass create` and `change-key`.

use std::io::{Read, Write};

use chaveiro_i18n::tr;
use chaveiro_proto::{Client, Request, Response};

use super::capabilities::lists;
use super::{Failure, daemon_status};

/// What `--save` says while the agent's dialog asks about the new vault.
#[must_use]
pub fn approve_new_vault_notice() -> &'static str {
    tr!("Approve the new vault in the chaveiro dialog.")
}

/// A name free for one more vault, for an agent that has one. `None` for an agent without
/// a vault, or one that cannot say: the database is made either way.
pub(super) fn name_beside_the_vaults<S: Read + Write + Sync>(
    client: &mut Client<S>,
) -> Option<String> {
    let Ok(Response::Status(status)) = client.call(&Request::Status) else { return None };
    if status.vault.is_none() && status.vaults.is_empty() {
        return None;
    }
    (2..).map(|n| format!("vault-{n}")).find(|name| status.vaults.iter().all(|v| v.name != *name))
}

/// Refuses `--save` for an agent that has a vault, or that cannot add one.
pub(super) fn no_vault_to_save_over<S: Read + Write + Sync>(
    client: &mut Client<S>,
) -> Result<(), Failure> {
    let status = daemon_status(client)?;
    if status.vault.is_some() || !status.vaults.is_empty() {
        return Err(Failure::VaultNotReady(
            tr!("(--save): expected an agent without a vault | received: one with a vault; \
                 create the database without --save and change the configuration file")
            .to_owned(),
        ));
    }
    if !lists(&status, "vault-setup") {
        return Err(Failure::VaultNotReady(
            tr!("(--save): expected an agent that can add a vault | received: an older one; \
                 restart it with the new version")
            .to_owned(),
        ));
    }
    Ok(())
}

/// What `chaveiro vault keepass create` says while the agent's dialog is open.
#[must_use]
pub fn new_database_notice() -> &'static str {
    tr!("Type the new database's master password twice in the chaveiro dialog.")
}

/// What `chaveiro vault keepass change-key` says while the agent's dialog is open.
#[must_use]
pub fn change_key_notice(keep_password: bool) -> &'static str {
    if keep_password {
        tr!("Type the current master password in the chaveiro dialog.")
    } else {
        tr!("Type the current master password in the chaveiro dialog, then the new one twice.")
    }
}

#[cfg(test)]
mod tests;
