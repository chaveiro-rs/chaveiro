// SPDX-License-Identifier: GPL-3.0-or-later

//! Items between files and vaults: `vault import`, `vault export` and `vault move`.

use std::io::{Read, Write};

use chaveiro_i18n::tr;
use chaveiro_proto::{Client, Request, Response, VaultMergePick};
use zeroize::Zeroizing;

use super::capabilities::check_knows_request;
use super::vault_write::ask_for_a_write;
use super::{Failure, TerminalAnswerer, printed, send};
use crate::render;

/// What `chaveiro vault export` says while the agent's dialog is open.
#[must_use]
pub fn export_notice(unencrypted: bool) -> &'static str {
    if unencrypted {
        tr!("Approve the export in the chaveiro dialog.")
    } else {
        tr!("Approve the export in the chaveiro dialog, then choose a password for the file \
             there.")
    }
}

/// Where `chaveiro vault move` puts the item: the vault, and the item of it to merge into
/// with what to keep of each field the two hold differently.
pub(super) struct MoveTarget<'a> {
    pub(super) to: &'a str,
    pub(super) into: Option<&'a str>,
    pub(super) keep: &'a [VaultMergePick],
}

/// `chaveiro vault import`: what it would add is printed first, then the daemon asks and
/// writes. A protected export is not read twice, so its password is asked once: the
/// dialog counts what it holds, and the report follows.
pub(super) fn import_into_vault<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: Request,
    json: bool,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let chosen = client.named_vault().map(str::to_owned);
    let chosen = chosen.as_deref();
    let mut previewed = false;
    if !json && let Request::VaultImport { dry_run: false, .. } = &request {
        let mut preview = request.clone();
        if let Request::VaultImport { dry_run, .. } = &mut preview {
            *dry_run = true;
        }
        match send(client, &preview, None)? {
            Response::VaultImport(report) if !report.needs_password => {
                // Nothing to create: the answer is the report, and nothing is asked.
                if report.counts.items() == 0 {
                    return Ok(Zeroizing::new(render::vault_import(&report, chosen)));
                }
                notice(&render::vault_import(&report, chosen));
                previewed = true;
            }
            Response::VaultImport(_) => {}
            _ => return Err(Failure::UnexpectedAnswer { request: "vault-import" }),
        }
    }
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultImport(report) => Some(printed(json, &report, |report| {
            if previewed && report.imported {
                render::vault_imported(report, chosen)
            } else {
                render::vault_import(report, chosen)
            }
        })),
        _ => None,
    })
}

/// `chaveiro vault move`: refused before anything is sent when the agent does not list
/// `vault-move`, or `vault-merge-preview` for a merge (an older agent would move the item
/// as a new one and ignore the item it merges into), then asked of the daemon, which moves
/// the item and asks the user.
pub(super) fn move_in_vault<S: Read + Write + Sync>(
    client: &mut Client<S>,
    item: &str,
    target: &MoveTarget<'_>,
    json: bool,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let (option, request, since) = match target.into {
        Some(_) => ("vault move --into", "vault-merge-preview", "the merge into an item"),
        None => ("vault move", "vault-move", "the move between vaults"),
    };
    check_knows_request(client, option, request, since)?;
    let request = Request::VaultMove {
        item: item.to_owned(),
        to: target.to.to_owned(),
        into: target.into.map(str::to_owned),
        picks: target.keep.to_vec(),
    };
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultMoved(answer) => Some(printed(json, &answer, render::vault_moved)),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
