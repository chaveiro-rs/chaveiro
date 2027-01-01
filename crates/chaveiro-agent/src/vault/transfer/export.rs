// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault export`: the items of a vault written to a new file.
//!
//! What goes in is what the official clients export: every personal item outside the trash,
//! the ones with the master password re-prompt among them. Organization items belong to the
//! organization and stay out. The agent asks for the master password whatever `cli_gate`
//! says, then for a password for the file unless the request asks for no encryption. The
//! file is private to the user and never replaces another.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use chaveiro_core::audit::WritePurpose;
use chaveiro_platform::safe_replace::{SystemSteps, replace_file};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, MAX_TRANSFER_NAMES, TransferLeft, TransferLoss, VaultExportFormat,
    VaultExportReport, VaultTransferOmission,
};
use chaveiro_ssh::agent::{Judgement, Question, QuestionOutcome};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::crypto::export_file::{EXPORT_KDF, seal_export};
use chaveiro_vault::model::SshKeyItem;
use zeroize::Zeroizing;

use super::import::{fit_keepass, vault_subject};
use super::{EarlierPassword, ImportedItem, ItemContent, bitwarden_json, counts_of};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::vault::commands::{not_answered, open_vault};
use crate::vault::items::Refusal;
use crate::vault::keepass::{NewDatabaseFile, create_database_holding};
use crate::vault::write::{Target, WriteRecords, approve_about, check_unlocked};
use crate::vault::{EditableItem, VaultItem};

const OPERATION: &str = "vault export";

/// What the dialog says about an empty password for the file.
const EMPTY_PASSWORD: prompt::Rejection = prompt::Rejection::EmptyNewPassword;

/// What `vault-export` asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ExportRequest<'a> {
    pub(crate) file: &'a str,
    pub(crate) format: VaultExportFormat,
    pub(crate) unencrypted: bool,
}

/// What an export of one vault would write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Contents {
    items: Vec<ImportedItem>,
    /// What the file does not get, and the items it touches.
    left_out: BTreeMap<TransferLoss, Vec<String>>,
}

impl Contents {
    fn folders(&self) -> usize {
        self.items.iter().filter_map(|item| item.folder.as_deref()).collect::<BTreeSet<_>>().len()
    }

    fn left(&self) -> Vec<TransferLeft> {
        self.left_out
            .iter()
            .map(|(what, names)| TransferLeft {
                what: *what,
                count: u32::try_from(names.len()).unwrap_or(u32::MAX),
            })
            .collect()
    }

    fn report(&self, vault: &str, file: &str) -> VaultExportReport {
        VaultExportReport {
            vault: vault.to_owned(),
            file: file.to_owned(),
            counts: counts_of(&self.items, self.folders()),
            left_out: self
                .left_out
                .iter()
                .map(|(what, names)| VaultTransferOmission {
                    what: *what,
                    count: u32::try_from(names.len()).unwrap_or(u32::MAX),
                    names: names.iter().take(MAX_TRANSFER_NAMES).cloned().collect(),
                })
                .collect(),
        }
    }
}

fn refused(reason: &str) -> ControlError {
    ControlError::new(ErrorCode::Failed, format!("({OPERATION}): {reason}")).with_reason("refused")
}

/// Refuses when something is at `path`, under any kind of entry.
fn nothing_at(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "(file {}): expected a path where nothing is | received: an existing file; an \
                 export replaces none",
                path.display()
            ),
        )),
        Err(error) => Err(error),
    }
}

/// Why `request` cannot be carried out, found before anybody is asked anything.
fn check_request(request: ExportRequest<'_>) -> Result<(), String> {
    let file = request.file;
    let path = Path::new(file);
    if request.unencrypted && request.format != VaultExportFormat::BitwardenJson {
        return Err("(unencrypted): expected it with a Bitwarden JSON export | received: a \
                    KeePass database, which is always encrypted"
            .to_owned());
    }
    if !path.is_absolute() {
        return Err(format!("(file {file}): expected an absolute path | received: a relative one"));
    }
    nothing_at(path).map_err(|error| error.to_string())?;
    if !path.parent().is_some_and(Path::is_dir) {
        return Err(format!(
            "(file {file}): expected an existing folder to make it in | received: none"
        ));
    }
    Ok(())
}

/// The content of the listed item `item`, secrets included.
fn content_of(vault: &OpenVault, item: &VaultItem) -> Result<ItemContent, String> {
    let read = vault.service.editable_item(&item.id).map_err(|error| error.to_string())?;
    let EditableItem::SshKey(parts) = read else {
        return Ok(ItemContent::Item(read));
    };
    let (Some(public_key), Some(fingerprint)) = (&item.public_key, &item.fingerprint) else {
        return Err("expected an SSH key with a public key the agent reads".to_owned());
    };
    let text = vault.service.private_key_for_move(&item.id).map_err(|error| error.to_string())?;
    let private_key = std::str::from_utf8(text.expose())
        .map(|text| Zeroizing::new(text.trim().to_owned()))
        .map_err(|_| "expected a private key that is text".to_owned())?;
    Ok(ItemContent::SshKey(SshKeyItem {
        name: parts.name,
        private_key,
        public_key: public_key.clone(),
        fingerprint: fingerprint.clone(),
        notes: parts.notes,
        fields: parts.fields,
        favorite: parts.favorite,
        folder_id: None,
    }))
}

/// The password history of item `id`, oldest first; empty when the source keeps none or
/// an entry of it does not read, which the report then names.
fn history_of(vault: &OpenVault, id: &str) -> Vec<EarlierPassword> {
    let Ok(dates) = vault.service.password_history(id) else {
        return Vec::new();
    };
    (1..)
        .zip(dates)
        .map(|(number, used)| {
            let password = vault.service.previous_password(id, number)?.value;
            Ok::<_, crate::vault::VaultError>(EarlierPassword { password, used })
        })
        .collect::<Result<_, _>>()
        .unwrap_or_default()
}

/// Reads what an export of `vault` to `format` would write.
fn contents(vault: &OpenVault, format: VaultExportFormat) -> Result<Contents, String> {
    let listed = vault.service.items().map_err(|error| error.to_string())?;
    let mut contents = Contents::default();
    let mut personal = Vec::with_capacity(listed.len());
    for item in &listed {
        let what = if item.organization_id.is_some() {
            TransferLoss::OrganizationItem
        } else if item.unreadable.is_some() {
            TransferLoss::SharedId
        } else {
            personal.push(item);
            continue;
        };
        contents.left_out.entry(what).or_default().push(item.name.clone());
    }
    let ids: Vec<&str> = personal.iter().map(|item| item.id.as_str()).collect();
    let extras = vault.service.extras_of(&ids).map_err(|error| error.to_string())?;
    for (listed, extras) in personal.into_iter().zip(extras) {
        let name = listed.name.clone();
        let leave = |contents: &mut Contents, what| {
            contents.left_out.entry(what).or_default().push(name.clone());
        };
        // An item this client does not model, such as one a newer client sealed whole.
        let Ok(mut content) = content_of(vault, listed) else {
            leave(&mut contents, TransferLoss::UnsupportedType);
            continue;
        };
        content.set_folder_id(None);
        // A database the items came from would resolve these; the file holds no target.
        if vault
            .service
            .field_references_in(content.create())
            .is_ok_and(|references| !references.is_empty())
        {
            leave(&mut contents, TransferLoss::FieldReference);
            continue;
        }
        // An account's password history. A KeePass entry keeps whole versions instead,
        // which a file of items has no place for.
        let history = if extras.history > 0 { history_of(vault, &listed.id) } else { Vec::new() };
        let carried = history.len();
        let mut item = ImportedItem {
            content,
            folder: listed.folder.clone(),
            reprompt: extras.reprompt,
            history,
        };
        let mut losses = Vec::new();
        for (held, what) in [
            (extras.attachments, TransferLoss::Attachments),
            (extras.passkeys, TransferLoss::Passkeys),
            (extras.history.saturating_sub(carried), TransferLoss::PasswordHistory),
        ] {
            if held > 0 {
                losses.push(what);
            }
        }
        if format == VaultExportFormat::Keepass {
            fit_keepass(&mut item, &mut losses);
        }
        for what in losses {
            leave(&mut contents, what);
        }
        contents.items.push(item);
    }
    Ok(contents)
}

/// Asks for the password that protects the export file, for the export of `target` the user
/// approved with `approval`. A question that ends without one is recorded with its reason.
fn ask_password(
    records: WriteRecords<'_>,
    vault: &OpenVault,
    target: &Target,
    approval: &str,
) -> Result<Zeroizing<String>, ControlError> {
    let WriteRecords { state, caller } = records;
    let file = target.name.as_str();
    let question = Question {
        ask: prompt::Ask::NewPassword,
        burst_seconds: None,
        subject: crate::vault::database_subject(file),
        action: prompt::Action::ExportPassword,
        origin: prompt::Origin::Local,
        process: caller.requester.process.clone(),
        asker: caller.asker(),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: state.vault_name_for_dialog(vault),
        unapproved_source: None,
    };
    let mut chosen = None;
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
            if password.is_empty() {
                return Judgement::Retry(EMPTY_PASSWORD.into());
            }
            chosen = Some(Zeroizing::new(password.to_owned()));
            Judgement::Accept
        });
    match chosen {
        Some(password) if outcome == QuestionOutcome::Accepted => Ok(password),
        _ => {
            records.unanswered(target, Some(approval), &outcome);
            let asker = state.agent.prompter_with(caller.terminal);
            Err(not_answered(OPERATION, "a password for the file", outcome, asker))
        }
    }
}

/// Makes the file. `password` is `None` only for an unencrypted export.
fn write(
    request: ExportRequest<'_>,
    items: &[ImportedItem],
    password: Option<&str>,
) -> Result<(), String> {
    let path = Path::new(request.file);
    let steps = SystemSteps::private();
    let text = match request.format {
        VaultExportFormat::Keepass => {
            let new = NewDatabaseFile { path, key_file: None };
            // An empty password is refused there.
            return create_database_holding(&new, password.unwrap_or_default(), items, &steps)
                .map(drop);
        }
        VaultExportFormat::BitwardenJson => bitwarden_json::write(items)?,
    };
    let sealed = password
        .map(|password| {
            let plain = std::str::from_utf8(&text).map_err(|error| error.to_string())?;
            seal_export(password, plain, &EXPORT_KDF, &mut system_rng())
                .map_err(|error| format!("(protected export): {error:?}"))
        })
        .transpose()?;
    let bytes = sealed.as_ref().map_or(text.as_slice(), |sealed| sealed.as_bytes());
    // Looked at again once the new file is written: nothing made meanwhile is replaced.
    replace_file(path, bytes, &steps, &mut |_| nothing_at(path)).map_err(|error| error.to_string())
}

/// Answers `vault-export`.
pub(crate) fn export(
    state: &DaemonState,
    caller: &Caller<'_>,
    request: ExportRequest<'_>,
) -> Result<VaultExportReport, ControlError> {
    let vault = open_vault(state, caller)?;
    check_unlocked(vault).map_err(Refusal::into_error)?;
    check_request(request).map_err(|reason| refused(&reason))?;
    let approved = contents(vault, request.format).map_err(|reason| refused(&reason))?;
    let report = approved.report(&vault.name, request.file);

    let records = WriteRecords { state, caller };
    let target = Target {
        name: request.file.to_owned(),
        id: None,
        purpose: WritePurpose::Export.to_string(),
        // The master password is asked for whatever the items say.
        reprompt: false,
    };
    let action = prompt::Action::ExportItems {
        file: request.file.to_owned(),
        unencrypted: request.unencrypted,
        counts: report.counts,
        left_out: approved.left(),
    };
    let subject = vault_subject(vault);
    let approval = approve_about(state, vault, caller, OPERATION, action, subject, &target)?;
    let password = (!request.unencrypted)
        .then(|| ask_password(records, vault, &target, approval))
        .transpose()?;
    // The dialogs may have stayed open while the vault changed or locked.
    check_unlocked(vault)
        .map_err(|refusal| records.refused_approved(&target, approval, refusal))?;
    let now = contents(vault, request.format)
        .map_err(|reason| records.failed(&target, approval, "unavailable", refused(&reason)))?;
    if now != approved {
        let error = ControlError::new(
            ErrorCode::Failed,
            format!(
                "({OPERATION}): expected the vault as it was when the dialog asked | received: \
                 one changed meanwhile; nothing was written, run the command again"
            ),
        );
        return Err(records.failed(&target, approval, "conflict", error));
    }
    write(request, &now.items, password.as_deref().map(String::as_str))
        .map_err(|reason| records.failed(&target, approval, "io", refused(&reason)))?;
    records.allowed(&target, approval);
    Ok(report)
}
