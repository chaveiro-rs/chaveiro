// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault import`: every item of a file, created in one write.
//!
//! The daemon reads the file, works out what would be created and what the vault cannot
//! keep, and asks once, with the counts. Then one write stores all of it: a
//! `POST /api/ciphers/import` to a server, one save of a KeePass database. An item the
//! vault already has (same type, name, user name and URIs) is left out unless the request
//! asks for duplicates, so running an import again creates nothing twice.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use chaveiro_core::audit::WritePurpose;
use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::policy_change::policy_changes;
use chaveiro_core::synced_policy::{is_certificate_setting, policy_setting};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, MAX_TRANSFER_NAMES, TransferCounts, TransferLoss, VaultImportColumn,
    VaultImportFormat, VaultImportReport, VaultKind,
};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use chaveiro_vault::account::PASSWORD_HISTORY_LIMIT;
use chaveiro_vault::model::{CustomField, CustomValue, ItemType, ssh_key_policy};
use zeroize::Zeroizing;

use super::bitwarden_json::{self, Export, OpenError};
use super::csv;
use super::{ImportedItem, ItemContent, LeftOut, ParsedFile, ParsedItem, SeenItems, counts_of};
use crate::control::{Caller, count};
use crate::daemon::{DaemonState, OpenVault};
use crate::vault::commands::{not_answered, open_vault};
use crate::vault::items::Refusal;
use crate::vault::write::{
    Recheck, Target, WriteRecords, approve_about, check_stayed_open, check_unlocked, write_approved,
};
use crate::vault::{
    EditableItem, PlannedWrite, VaultItem, VaultState, database_subject, read_wiped,
};

const OPERATION: &str = "vault import";

/// The largest file read: an export holds no attachments, so it is small.
const MAX_IMPORT_FILE: u64 = 10 * 1024 * 1024;

/// The most items one import creates, and the most folders: under the official server's
/// limits for one request.
const MAX_IMPORT_ITEMS: usize = 5000;
const MAX_IMPORT_FOLDERS: usize = 1000;

/// The most characters of an item's name the report shows.
const MAX_SHOWN_NAME: usize = 200;

/// What `vault-import` asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ImportRequest<'a> {
    pub(crate) file: &'a str,
    pub(crate) format: VaultImportFormat,
    pub(crate) columns: &'a [VaultImportColumn],
    pub(crate) duplicates: bool,
    pub(crate) dry_run: bool,
    pub(crate) prompt: bool,
}

fn refused(reason: &str) -> ControlError {
    ControlError::new(ErrorCode::Failed, format!("({OPERATION}): {reason}")).with_reason("refused")
}

/// The text of `file`, which must be a regular file of bounded size.
fn read_file(file: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = Path::new(file);
    if !path.is_absolute() {
        return Err(format!("(file {file}): expected an absolute path | received: a relative one"));
    }
    let unreadable = |error: std::io::Error| {
        format!("(file {file}): expected a file that can be read | received: {error}")
    };
    // Looked at before it is opened: opening a named pipe would wait for a writer.
    if !fs::metadata(path).map_err(unreadable)?.is_file() {
        return Err(format!("(file {file}): expected a regular file | received: something else"));
    }
    let opened = fs::File::open(path).map_err(unreadable)?;
    let length = opened.metadata().map_err(unreadable)?.len();
    if length > MAX_IMPORT_FILE {
        return Err(format!(
            "(file {file}): expected at most {MAX_IMPORT_FILE} bytes | received: more; split it"
        ));
    }
    read_wiped(opened, length).map_err(unreadable)
}

/// `bytes` of the file of `request` as text.
fn text_of<'a>(bytes: &'a [u8], request: ImportRequest<'_>) -> Result<&'a str, String> {
    std::str::from_utf8(bytes).map_err(|_| {
        format!("(file {}): expected UTF-8 text | received: other bytes", request.file)
    })
}

/// What `text` holds: what [`open_file`] returned, read again after the dialog.
fn parse_again(text: &[u8], request: ImportRequest<'_>) -> Result<ParsedFile, String> {
    let text = text_of(text, request)?;
    match request.format {
        VaultImportFormat::Csv => csv::parse(text, request.columns),
        VaultImportFormat::BitwardenJson => bitwarden_json::plain(text),
    }
}

/// A file as [`open_file`] read it.
struct OpenedFile {
    /// Its text, which for a protected file is the export inside. Wiped when dropped.
    text: Zeroizing<Vec<u8>>,
    /// What the text holds.
    parsed: ParsedFile,
}

/// The file of `request` and what it holds, once its password was asked for if it is
/// protected; `None` for a protected one that may not ask.
fn open_file(
    state: &DaemonState,
    caller: &Caller<'_>,
    vault: &OpenVault,
    request: ImportRequest<'_>,
) -> Result<Option<OpenedFile>, ControlError> {
    let bytes = read_file(request.file).map_err(|reason| refused(&reason))?;
    let text = text_of(&bytes, request).map_err(|reason| refused(&reason))?;
    let parsed = match request.format {
        VaultImportFormat::Csv => csv::parse(text, request.columns),
        VaultImportFormat::BitwardenJson => match bitwarden_json::parse(text) {
            Ok(Export::Protected(_)) if request.dry_run && !request.prompt => return Ok(None),
            Ok(Export::Protected(protected)) => {
                return open_protected(state, caller, vault, request.file, &protected).map(Some);
            }
            Ok(Export::Plain(parsed)) => Ok(parsed),
            Err(reason) => Err(reason),
        },
    }
    .map_err(|reason| refused(&reason))?;
    Ok(Some(OpenedFile { text: bytes, parsed }))
}

/// Asks for the password of a protected export until it opens the file. Returns the text it
/// protects, and what that holds.
fn open_protected(
    state: &DaemonState,
    caller: &Caller<'_>,
    vault: &OpenVault,
    file: &str,
    protected: &bitwarden_json::Protected,
) -> Result<OpenedFile, ControlError> {
    let question = caller.question(
        prompt::Ask::Passphrase,
        database_subject(file),
        prompt::Action::OpenImport,
        state.vault_name_for_dialog(vault),
        None,
    );
    let mut opened = None;
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            let password = response.secret.as_ref().map_or("", prompt::Secret::expose);
            match protected.open(password) {
                Ok((mut text, parsed)) => {
                    // The same buffer, not a copy.
                    let text = Zeroizing::new(std::mem::take(&mut *text).into_bytes());
                    opened = Some(OpenedFile { text, parsed });
                    Judgement::Accept
                }
                Err(OpenError::WrongPassword) => {
                    Judgement::Retry(prompt::Rejection::WrongPassphrase.into())
                }
                Err(OpenError::Unreadable(reason)) => Judgement::Stop(reason),
            }
        });
    match opened {
        Some(opened) if outcome == QuestionOutcome::Accepted => Ok(opened),
        _ => {
            let asker = state.agent.prompter_with(caller.terminal);
            Err(not_answered(OPERATION, "the file's password", outcome, asker))
        }
    }
}

/// What makes two items the same one to an import: their type, name, and for a login the
/// user name and URIs, for an SSH key its fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Identity {
    kind: i64,
    name: String,
    username: String,
    addresses: Vec<String>,
}

impl Identity {
    fn new(kind: ItemType, name: &str, username: Option<&str>, mut addresses: Vec<String>) -> Self {
        addresses.sort();
        Self {
            kind: kind.wire_number(),
            name: name.to_owned(),
            username: username.unwrap_or_default().to_owned(),
            addresses,
        }
    }

    fn of_listed(item: &VaultItem) -> Self {
        let (username, addresses) = match item.item_type {
            ItemType::Login => (item.username.as_deref(), item.uris.clone()),
            ItemType::SshKey => (None, item.fingerprint.clone().into_iter().collect()),
            _ => (None, Vec::new()),
        };
        Self::new(item.item_type, &item.name, username, addresses)
    }

    fn of_content(content: &ItemContent) -> Self {
        match content {
            ItemContent::Item(EditableItem::Login(login)) => Self::new(
                ItemType::Login,
                &login.name,
                login.username.as_deref(),
                login.uris.iter().filter_map(|uri| uri.uri.clone()).collect(),
            ),
            ItemContent::SshKey(key) => {
                Self::new(ItemType::SshKey, &key.name, None, vec![key.fingerprint.clone()])
            }
            ItemContent::Item(item) => {
                Self::new(item.item_type(), content.name(), None, Vec::new())
            }
        }
    }
}

/// Drops the `chaveiro.*` settings of an SSH key when they would ask for less than the
/// default: a file must not decide that a key signs without being asked about, and the
/// dialog does not show a key's policy. Stricter settings are kept.
fn drop_looser_policy(item: &mut ImportedItem, losses: &mut Vec<TransferLoss>) {
    let ItemContent::SshKey(key) = &mut item.content else {
        return;
    };
    let is_policy = |field: &CustomField| {
        field
            .name
            .as_deref()
            .and_then(policy_setting)
            .is_some_and(|setting| !is_certificate_setting(setting))
    };
    let settings: Vec<(String, String)> = key
        .fields
        .iter()
        .filter(|field| is_policy(field))
        .map(|field| {
            let value = match &field.value {
                CustomValue::Text(value) => value.clone(),
                CustomValue::Hidden(value) => value.as_ref().map(|value| value.to_string()),
                CustomValue::Boolean(value) => value.map(|value| value.to_string()),
                CustomValue::Linked(_) => None,
            };
            (field.name.clone().unwrap_or_default(), value.unwrap_or_default())
        })
        .collect();
    let (policy, _warnings) = ssh_key_policy(&settings);
    if policy_changes(&KeyPolicy::vault_default(), &policy).iter().any(|change| change.loosens) {
        key.fields.retain(|field| !is_policy(field));
        losses.push(TransferLoss::LooserPolicy);
    }
}

/// The history items a new KeePass database keeps for each entry, and the most an import
/// brings into one.
const KEEPASS_HISTORY_ITEMS: usize = 10;

/// Drops from `item` what a KeePass database keeps no place for, naming each.
pub(super) fn fit_keepass(item: &mut ImportedItem, losses: &mut Vec<TransferLoss>) {
    if std::mem::take(&mut item.reprompt) {
        losses.push(TransferLoss::Reprompt);
    }
    // A reference in a history entry would be resolved to another entry's value by whoever
    // reads it there.
    let listed = item.history.len();
    item.history.retain(|past| !past.password.to_ascii_lowercase().contains("{ref:"));
    let older = item.history.len().saturating_sub(KEEPASS_HISTORY_ITEMS);
    item.history.drain(..older);
    if item.history.len() < listed {
        losses.push(TransferLoss::PasswordHistory);
    }
    // A group path: the empty parts of a name such as `a//b` or `/a` are none.
    item.folder = item.folder.take().and_then(|folder| {
        let parts: Vec<&str> = folder.split('/').filter(|part| !part.is_empty()).collect();
        (!parts.is_empty()).then(|| parts.join("/"))
    });
    let (favorite, fields) = match &mut item.content {
        ItemContent::Item(EditableItem::Login(login)) => {
            // Every URI loses its match type, so this must not stop at the first one.
            if login.uris.iter_mut().filter_map(|uri| uri.match_type.take()).count() > 0 {
                losses.push(TransferLoss::UriMatch);
            }
            (&mut login.favorite, &mut login.fields)
        }
        ItemContent::Item(EditableItem::Note(note) | EditableItem::SshKey(note)) => {
            (&mut note.favorite, &mut note.fields)
        }
        ItemContent::Item(EditableItem::Card(card)) => (&mut card.favorite, &mut card.fields),
        ItemContent::Item(EditableItem::Identity(identity)) => {
            (&mut identity.favorite, &mut identity.fields)
        }
        ItemContent::SshKey(key) => (&mut key.favorite, &mut key.fields),
    };
    if std::mem::take(favorite) {
        losses.push(TransferLoss::Favorite);
    }
    let count = fields.len();
    fields.retain(|field| !matches!(field.value, CustomValue::Linked(_)));
    if fields.len() < count {
        losses.push(TransferLoss::LinkedField);
    }
    let mut checkbox = false;
    for field in fields {
        if let CustomValue::Boolean(value) = field.value {
            checkbox = true;
            field.value = CustomValue::Text(value.map(|value| value.to_string()));
        }
    }
    if checkbox {
        losses.push(TransferLoss::CheckboxAsText);
    }
}

/// What an import of one file into one vault would do.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    /// What is created.
    items: Vec<ImportedItem>,
    /// The folders made for them.
    folders: Vec<String>,
    /// The names of the items the vault has already.
    duplicates: Vec<String>,
    /// What is lost, and the items or columns it touches.
    left_out: LeftOut,
}

impl Plan {
    fn counts(&self) -> TransferCounts {
        TransferCounts {
            duplicates: count(self.duplicates.len()),
            ..counts_of(&self.items, self.folders.len())
        }
    }

    fn report(&self, vault: &str) -> VaultImportReport {
        let shown = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .take(MAX_TRANSFER_NAMES)
                .map(|name| name.chars().take(MAX_SHOWN_NAME).collect())
                .collect()
        };
        VaultImportReport {
            vault: vault.to_owned(),
            counts: self.counts(),
            folders: shown(&self.folders),
            duplicates: shown(&self.duplicates),
            left_out: self.left_out.omissions(shown),
            ..VaultImportReport::default()
        }
    }
}

/// Works out what `parsed` would add to `vault`, as it is now.
fn plan(vault: &OpenVault, parsed: ParsedFile, duplicates: bool) -> Result<Plan, String> {
    let existing: BTreeSet<Identity> = vault
        .service
        .items()
        .map_err(|error| error.to_string())?
        .iter()
        .map(Identity::of_listed)
        .collect();
    let mut plan = Plan {
        items: Vec::new(),
        folders: Vec::new(),
        duplicates: Vec::new(),
        left_out: LeftOut::default(),
    };
    for (name, what) in parsed.skipped {
        plan.left_out.add(what, name);
    }
    for column in parsed.columns {
        plan.left_out.add(TransferLoss::Column, column);
    }
    let mut folders = BTreeSet::new();
    for ParsedItem { mut item, mut losses } in parsed.items {
        drop_looser_policy(&mut item, &mut losses);
        if vault.kind == VaultKind::Keepass {
            fit_keepass(&mut item, &mut losses);
        } else if item.history.len() > PASSWORD_HISTORY_LIMIT {
            item.history.drain(..item.history.len() - PASSWORD_HISTORY_LIMIT);
            losses.push(TransferLoss::PasswordHistory);
        }
        let name = item.content.name().to_owned();
        if !duplicates && existing.contains(&Identity::of_content(&item.content)) {
            plan.duplicates.push(name);
            continue;
        }
        if vault.service.check_import(&item).is_err() {
            let what = if vault
                .service
                .field_references_in(item.content.create())
                .is_ok_and(|references| !references.is_empty())
            {
                TransferLoss::FieldReference
            } else {
                TransferLoss::Refused
            };
            plan.left_out.add(what, name);
            continue;
        }
        for what in losses {
            plan.left_out.add(what, name.clone());
        }
        if let Some(folder) = &item.folder
            && !vault.service.has_folder(folder)
        {
            folders.insert(folder.clone());
        }
        plan.items.push(item);
    }
    plan.folders = folders.into_iter().collect();
    if plan.items.len() > MAX_IMPORT_ITEMS || plan.folders.len() > MAX_IMPORT_FOLDERS {
        return Err(format!(
            "expected at most {MAX_IMPORT_ITEMS} items and {MAX_IMPORT_FOLDERS} new folders \
             in one import | received: {} items and {} folders; split the file",
            plan.items.len(),
            plan.folders.len()
        ));
    }
    Ok(plan)
}

/// The subject of the approval: the vault as a whole.
pub(crate) fn vault_subject(vault: &OpenVault) -> prompt::Subject {
    match vault.service.state() {
        VaultState::Unlocked { email, .. } | VaultState::Locked { email, .. }
            if vault.kind == VaultKind::Bitwarden =>
        {
            vault.dialog_subject(&email)
        }
        _ => database_subject(&vault.source),
    }
}

/// Answers `vault-import`.
pub(crate) fn import(
    state: &DaemonState,
    caller: &Caller<'_>,
    request: ImportRequest<'_>,
) -> Result<VaultImportReport, ControlError> {
    let vault = open_vault(state, caller)?;
    check_unlocked(vault).map_err(Refusal::into_error)?;
    let times_closed = vault.service.times_closed();
    let Some(OpenedFile { text, parsed }) = open_file(state, caller, vault, request)? else {
        return Ok(VaultImportReport {
            vault: vault.name.clone(),
            needs_password: true,
            ..VaultImportReport::default()
        });
    };
    let mut planned = plan(vault, parsed, request.duplicates).map_err(|reason| refused(&reason))?;
    let mut report = planned.report(&vault.name);
    if request.dry_run || planned.items.is_empty() {
        return Ok(report);
    }

    // While the dialog is open the text is held sealed, for as long as the vault stays
    // unlocked, and of the items only a digest: reading a protected file again would take
    // its password.
    let waiting =
        vault.service.seal_while_waiting(&text).map_err(|error| refused(&error.to_string()))?;
    drop(text);
    let seen =
        SeenItems::take(std::mem::take(&mut planned.items)).map_err(|reason| refused(&reason))?;

    let records = WriteRecords { state, caller };
    let target = Target {
        name: request.file.to_owned(),
        id: None,
        purpose: WritePurpose::Import.to_string(),
        // The file is named, not an item: the dialog asks as the gate does.
        reprompt: false,
    };
    let action = prompt::Action::ImportItems {
        file: request.file.to_owned(),
        counts: report.counts,
        left_out: planned.left_out.counted(),
    };
    let approval =
        approve_about(state, vault, caller, OPERATION, action, vault_subject(vault), &target)?;
    check_stayed_open(vault, OPERATION, times_closed)
        .map_err(|refusal| records.refused_approved(&target, approval, refusal))?;
    let to_write = Cell::new(Vec::new());
    // Under the sync turn: an item another device added meanwhile would be a duplicate the
    // dialog did not count. Opened here and not before, as the sync waits on the network.
    let unchanged = || {
        let text = waiting.open().map_err(|error| format!("({OPERATION}): {error}"))?;
        let mut now = plan(vault, parse_again(&text, request)?, request.duplicates)?;
        let items = std::mem::take(&mut now.items);
        if now != planned || !seen.are(&items)? {
            return Err(format!(
                "({OPERATION}): expected the vault as it was when the dialog asked | received: \
                 one changed meanwhile; nothing was written, run the command again"
            ));
        }
        to_write.set(items);
        Ok(())
    };
    let written =
        write_approved(vault, &PlannedWrite::Import(&to_write), Recheck::Unchanged(&unchanged));
    let written = records.settled(vault, OPERATION, &target, approval, written)?;
    // The sync after the write brought the items: serve the SSH keys among them now.
    state.rebuild_keys();
    records.allowed(&target, approval);
    report.imported = true;
    report.sync_problem = written.sync_problem;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use chaveiro_vault::model::SshKeyItem;

    use super::*;
    use crate::vault::transfer::EarlierPassword;

    fn key_with(fields: &[(&str, &str)]) -> ImportedItem {
        ImportedItem {
            history: Vec::new(),
            content: ItemContent::SshKey(SshKeyItem {
                name: "work".into(),
                private_key: Zeroizing::new(String::new()),
                public_key: String::new(),
                fingerprint: String::new(),
                notes: None,
                fields: fields
                    .iter()
                    .map(|(name, value)| CustomField::text((*name).to_owned(), (*value).to_owned()))
                    .collect(),
                favorite: false,
                folder_id: None,
            }),
            folder: None,
            reprompt: false,
        }
    }

    #[test]
    fn a_keepass_entry_takes_the_newest_history_and_no_reference_in_it() {
        let mut item = key_with(&[]);
        item.history = (1..=12)
            .map(|number| format!("old-{number}"))
            .chain(["{REF:P@I:0123}".to_owned()])
            .map(|password| EarlierPassword { password: Zeroizing::new(password), used: None })
            .collect();
        let mut losses = Vec::new();

        fit_keepass(&mut item, &mut losses);

        let kept: Vec<&str> = item.history.iter().map(|past| past.password.as_str()).collect();
        assert_eq!((kept.len(), kept[0], kept[9]), (10, "old-3", "old-12"));
        assert_eq!(losses, [TransferLoss::PasswordHistory]);
    }

    fn field_names(item: &ImportedItem) -> Vec<String> {
        let ItemContent::SshKey(key) = &item.content else {
            panic!("(item): expected an SSH key");
        };
        key.fields.iter().filter_map(|field| field.name.clone()).collect()
    }

    #[test]
    fn a_file_cannot_give_a_key_a_looser_policy_than_the_default() {
        for loosening in [("chaveiro.gate", "none"), (" Chaveiro.Origins ", "local,forwarded:*")] {
            let mut item = key_with(&[loosening, ("chaveiro.certificate", "cert"), ("note", "x")]);
            let mut losses = Vec::new();

            drop_looser_policy(&mut item, &mut losses);

            assert_eq!(field_names(&item), ["chaveiro.certificate", "note"], "({loosening:?})");
            assert_eq!(losses, [TransferLoss::LooserPolicy], "({loosening:?})");
        }
        let mut strict = key_with(&[("chaveiro.gate", "master"), ("chaveiro.prompt", "gui-only")]);
        let mut losses = Vec::new();

        drop_looser_policy(&mut strict, &mut losses);

        assert_eq!(field_names(&strict), ["chaveiro.gate", "chaveiro.prompt"]);
        assert!(losses.is_empty(), "(a stricter policy): {losses:?}");
    }
}
