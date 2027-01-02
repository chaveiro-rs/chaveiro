// SPDX-License-Identifier: GPL-3.0-or-later

//! Writes to the vault over the control channel: create and edit a login, secure note,
//! card or identity, create an SSH key item, move any of those to the trash and bring it
//! back, and generate a password. A restore rebuilds the key list, so a restored SSH key
//! item is served again.
//!
//! A new SSH key is generated here only after the user approves; an imported one arrives
//! decrypted from the client, which read the key file. Either way the item holds the
//! private key as an unencrypted OpenSSH PEM, encrypted under the item key by the vault.
//!
//! A write is asked about at least as strictly as a reveal. The dialog asks whatever
//! `[vault].cli_gate` says, and one click when it says `none`: a value released to a
//! script that asked once costs nothing more, while a write nobody saw could replace a
//! password the user relies on. A terminal asks for the master password, as it does for a
//! reveal. The daemon's own window gets no exemption: it does not write yet, and a click
//! there is no approval of this item.
//!
//! What can be refused without the user is refused before the dialog: a vault that is not
//! unlocked, an item that is unknown, ambiguous or of another type than the write is for,
//! an item the account would not write (an organization's, a sealed blob, an account at
//! security version 2 or more, one in the trash, or for a restore one outside it), content
//! that does not read back as stored, an edit that changes nothing or sets a checkbox to
//! something other than true or false. The dialog shows the values a save writes, except
//! secrets, which it names; of a card number, only its last four digits. Every write that
//! gets past those checks is one audit record, allowed, denied or failed, naming the item
//! and what the write touched. Never a value.

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink, WritePurpose};
use chaveiro_core::engine::Prompter;
use chaveiro_core::policy::Gate;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, FOLDER_FIELD, PasswordRules, SecretText, VaultKind, VaultLogin,
    VaultLoginChanges, VaultNewItem, VaultSshKeyChanges, VaultWritten,
};
use chaveiro_ssh::agent::{Judgement, QuestionOutcome};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::generator::{self, generate_password};
use chaveiro_vault::model::ItemType;

use super::commands::{
    audit_outcome_of, judge_master_password, keyring_advice, not_answered, open_vault,
    record_question, vault_event,
};
use super::items::{Refusal, find_item, may_be_named, shown_name};
use super::{
    CheckedWriteError, ClosedVault, Deletion, EditableItem, PlannedWrite, VaultItem, WriteError,
    Written, collections,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault, VaultCommand};

mod checks;
mod content;
mod dialog;
mod ssh_key;

pub(super) use checks::{
    SeenDeletion, check_deletes_as_shown, check_keepass, check_server_delete, check_stayed_open,
    check_still_trashed, check_unlocked, folder_reason, listed_refusals, refusal_of,
};
use checks::{check_changes, check_new_item, check_personal, check_type, chosen_folder};
pub(crate) use content::{Changes, NewItem};
use dialog::with_change;
pub(super) use dialog::{expiry, identity_words, named, number_change_of, person_name};
pub(crate) use ssh_key::create_ssh_key;
use ssh_key::{
    check_rename_keeps_entries, check_restored_key_free, restore_ssh_key_action, restored_ssh_key,
};

/// Where a client asked a new item of an organization to go, as it named it.
#[derive(Clone, Copy)]
pub(crate) struct AskedPlace<'a> {
    organization: &'a str,
    collections: &'a [String],
}

/// One write a client asked for.
pub(crate) enum Wanted<'a> {
    /// A new item: the user's own, or an organization's in the collections named.
    Create(NewItem<'a>, Option<AskedPlace<'a>>),
    Edit {
        item: &'a str,
        changes: Changes<'a>,
    },
    Trash {
        item: &'a str,
    },
    Restore {
        item: &'a str,
    },
    Delete {
        item: &'a str,
    },
}

impl Wanted<'_> {
    const EDIT_OPERATION: &'static str = "vault edit";
    const TRASH_OPERATION: &'static str = "vault rm";
    const RESTORE_OPERATION: &'static str = "vault restore";
    const DELETE_OPERATION: &'static str = "vault trash delete";

    /// The command line's name for it, which error messages start with.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Create(..) => "vault add",
            Self::Edit { .. } => Self::EDIT_OPERATION,
            Self::Trash { .. } => Self::TRASH_OPERATION,
            Self::Restore { .. } => Self::RESTORE_OPERATION,
            Self::Delete { .. } => Self::DELETE_OPERATION,
        }
    }

    /// What the audit log records as its purpose: `create`, `create card`, `edit
    /// <fields>`, `trash`, `delete`, `restore`. `deletes_for_good` is whether a trash
    /// deletes in this vault (see [`Wanted::deletes_for_good`]): the log says `delete`
    /// then, as the dialog does.
    fn purpose(&self, deletes_for_good: bool) -> String {
        let fields;
        let purpose = match self {
            Self::Create(NewItem::Login(_), _) => WritePurpose::Create,
            Self::Create(NewItem::Note(_), _) => WritePurpose::CreateNote,
            Self::Create(NewItem::Card(_), _) => WritePurpose::CreateCard,
            Self::Create(NewItem::Identity(_), _) => WritePurpose::CreateIdentity,
            Self::Edit { changes, .. } => {
                fields = changes.touched().join(", ");
                WritePurpose::Edit(&fields)
            }
            Self::Trash { .. } if deletes_for_good => WritePurpose::Delete,
            Self::Trash { .. } => WritePurpose::Trash,
            Self::Restore { .. } => WritePurpose::Restore,
            Self::Delete { .. } => WritePurpose::Delete,
        };
        purpose.to_string()
    }

    /// Whether this write deletes an item for good, with nothing to restore it from: a
    /// trash in a vault that has none to move it to. Asked of the vault before the dialog,
    /// so the user is told what the write does.
    fn deletes_for_good(&self, vault: &OpenVault) -> bool {
        match self {
            Self::Delete { .. } => true,
            Self::Trash { .. } => vault.service.trash_deletes_for_good(),
            _ => false,
        }
    }

    /// What the dialog asks to do. `found` is the item an edit changes, as listed, and
    /// `current` its content. `deletes_for_good` is [`Wanted::deletes_for_good`].
    fn action(
        &self,
        found: Option<&VaultItem>,
        current: Option<&EditableItem>,
        deletes_for_good: bool,
    ) -> prompt::Action {
        match self {
            Self::Create(new, _) => new.dialog(),
            Self::Edit { changes, .. } => changes.dialog(found, current),
            Self::Trash { .. } if deletes_for_good => prompt::Action::DeleteItem,
            Self::Trash { .. } => prompt::Action::TrashItem,
            Self::Restore { .. } => prompt::Action::RestoreItem,
            Self::Delete { .. } => prompt::Action::DeleteItem,
        }
    }

    /// The item types it may be about.
    fn types(&self) -> &'static [ItemType] {
        match self {
            Self::Create(..) => &[],
            Self::Edit { changes, .. } => match changes.item_type() {
                ItemType::SecureNote => &[ItemType::SecureNote],
                ItemType::Card => &[ItemType::Card],
                ItemType::Identity => &[ItemType::Identity],
                ItemType::SshKey => &[ItemType::SshKey],
                _ => &[ItemType::Login],
            },
            Self::Trash { .. } | Self::Restore { .. } | Self::Delete { .. } => WRITTEN_TYPES,
        }
    }
}

/// The item types the daemon writes: the ones it edits, moves to the trash and brings back.
/// An SSH key's edit leaves the key alone; an account refuses it, a KeePass database takes
/// it.
pub(super) const WRITTEN_TYPES: &[ItemType] =
    &[ItemType::Login, ItemType::SecureNote, ItemType::Card, ItemType::Identity, ItemType::SshKey];

/// The item a write is about.
pub(super) struct Target {
    /// Its name, as the dialog and the audit log show it.
    pub(super) name: String,
    /// Its id; `None` for an item yet to be created.
    pub(super) id: Option<String>,
    /// What the audit log records as the purpose.
    pub(super) purpose: String,
    /// The item asks for the master password again, so a write to it does too.
    pub(super) reprompt: bool,
}

/// Answers `vault-create-login`.
pub(crate) fn create(
    state: &DaemonState,
    caller: &Caller<'_>,
    login: &VaultLogin,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Create(NewItem::Login(login), None))
}

/// Answers `vault-edit-login`.
pub(crate) fn edit(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    changes: &VaultLoginChanges,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Edit { item, changes: Changes::Login(changes) })
}

/// Answers `vault-trash`.
pub(crate) fn trash(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Trash { item })
}

/// Answers `vault-delete`.
pub(crate) fn delete(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Delete { item })
}

/// Answers `vault-restore`.
pub(crate) fn restore(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Restore { item })
}

/// Answers `vault-create-note`, `vault-create-card` and `vault-create-identity`.
pub(crate) fn create_item(
    state: &DaemonState,
    caller: &Caller<'_>,
    new: NewItem<'_>,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Create(new, None))
}

/// Answers `vault-create-in-collections`.
pub(crate) fn create_in_collections(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &VaultNewItem,
    organization: &str,
    collections: &[String],
) -> Result<VaultWritten, ControlError> {
    let place = AskedPlace { organization, collections };
    carry_out(state, caller, &Wanted::Create(item.into(), Some(place)))
}

/// Answers `vault-edit-note`, `vault-edit-card` and `vault-edit-identity`.
pub(crate) fn edit_item(
    state: &DaemonState,
    caller: &Caller<'_>,
    item: &str,
    changes: Changes<'_>,
) -> Result<VaultWritten, ControlError> {
    carry_out(state, caller, &Wanted::Edit { item, changes })
}

/// Answers `vault-generate-password`: a password made to `rules` from the system's
/// random source. It needs no vault and asks nothing: the password is new, so nothing is
/// released.
pub(crate) fn generate(rules: &PasswordRules) -> Result<SecretText, ControlError> {
    let password = generate_password(&generator_rules(rules), &mut system_rng())
        .map_err(|error| ControlError::new(ErrorCode::Failed, error.to_string()))?;
    Ok(SecretText::new(String::from(password.as_str())))
}

/// The rules of the wire as the generator takes them.
fn generator_rules(rules: &PasswordRules) -> generator::PasswordRules {
    generator::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    }
}

/// A record of a write to `target` for `caller`.
pub(super) fn write_event(
    caller: &Caller<'_>,
    outcome: AuditOutcome,
    target: &Target,
) -> AuditEvent {
    AuditEvent {
        subject_id: target.id.clone(),
        purpose: Some(target.purpose.clone()),
        ..vault_event(AuditAction::Write, outcome, &target.name, caller)
    }
}

/// Whether an approved write looks at the vault again before it is written. Every write
/// names one: the dialog can stay open long enough for the vault to change under it.
#[derive(Clone, Copy)]
pub(super) enum Recheck<'a> {
    /// Written only while the closure finds the vault as the dialog described it, checked
    /// under the sync turn, and refused as a conflict otherwise, or as locked when the vault
    /// was closed meanwhile (see
    /// [`VaultService::write_if_unchanged`](super::VaultService::write_if_unchanged)).
    Unchanged(&'a dyn Fn() -> Result<(), String>),
    /// Written with no look under the sync turn: a change made meanwhile is left to the
    /// source's own rule for it.
    Skipped,
}

/// Writes `plan` to `vault`, after `recheck`.
pub(super) fn write_approved(
    vault: &OpenVault,
    plan: &PlannedWrite<'_>,
    recheck: Recheck<'_>,
) -> Result<Written, CheckedWriteError> {
    match recheck {
        Recheck::Unchanged(unchanged) => vault.service.write_if_unchanged(plan, unchanged),
        Recheck::Skipped => vault.service.write(plan).map_err(CheckedWriteError::Write),
    }
}

/// The audit records of the writes one request asks for: every refusal, failure and
/// success, each naming the item or what stands for it.
#[derive(Clone, Copy)]
pub(super) struct WriteRecords<'a> {
    pub(super) state: &'a DaemonState,
    pub(super) caller: &'a Caller<'a>,
}

impl WriteRecords<'_> {
    fn record(
        self,
        outcome: AuditOutcome,
        reason: Option<&str>,
        approval: Option<&str>,
        target: &Target,
    ) {
        self.state.audit.record(AuditEvent {
            reason: reason.map(str::to_owned),
            approval: approval.map(str::to_owned),
            ..write_event(self.caller, outcome, target)
        });
    }

    /// Records a write refused before the dialog; returns the error the client gets.
    pub(super) fn refused(self, target: &Target, refusal: Refusal) -> ControlError {
        self.record(AuditOutcome::Refused, Some(refusal.reason), None, target);
        refusal.into_error()
    }

    /// [`WriteRecords::refused`], for a write the user had approved with `approval`.
    pub(super) fn refused_approved(
        self,
        target: &Target,
        approval: &str,
        refusal: Refusal,
    ) -> ControlError {
        self.record(AuditOutcome::Refused, Some(refusal.reason), Some(approval), target);
        refusal.into_error()
    }

    /// Records an approved write that did not go through for `reason`; returns `error` with
    /// that reason.
    pub(super) fn failed(
        self,
        target: &Target,
        approval: &str,
        reason: &str,
        error: ControlError,
    ) -> ControlError {
        self.record(AuditOutcome::Failed, Some(reason), Some(approval), target);
        error.with_reason(reason)
    }

    /// What `operation`'s approved write to `vault` came to. A write that did not happen is
    /// recorded here: as refused when the recheck found a change, and as failed otherwise,
    /// which takes in a vault that was closed before the recheck was over. One that did is
    /// the caller's to record with [`WriteRecords::allowed`], once it knows what the record
    /// names.
    pub(super) fn settled(
        self,
        vault: &OpenVault,
        operation: &str,
        target: &Target,
        approval: &str,
        written: Result<Written, CheckedWriteError>,
    ) -> Result<Written, ControlError> {
        written.map_err(|error| match error {
            CheckedWriteError::Changed(problem) => {
                let error = ControlError::new(ErrorCode::Failed, problem);
                self.refused_approved(target, approval, Refusal { reason: "conflict", error })
            }
            CheckedWriteError::Write(error) => {
                let keyring_problem = vault.service.keyring_problem();
                let (reason, failure) = write_failure(
                    operation,
                    &vault.source,
                    vault.kind,
                    keyring_problem.as_deref(),
                    &error,
                    &|command| vault.command(command),
                );
                self.failed(target, approval, reason, failure)
            }
        })
    }

    /// Records a second question, after the one the user approved the write with (`approval`),
    /// that `outcome` ended without the answer the write needs.
    pub(super) fn unanswered(self, target: &Target, approval: &str, outcome: &QuestionOutcome) {
        self.record(audit_outcome_of(outcome), outcome.audit_reason(), Some(approval), target);
    }

    /// Records an approved write that went through.
    pub(super) fn allowed(self, target: &Target, approval: &str) {
        self.record(AuditOutcome::Allowed, None, Some(approval), target);
    }
}

fn carry_out(
    state: &DaemonState,
    caller: &Caller<'_>,
    wanted: &Wanted<'_>,
) -> Result<VaultWritten, ControlError> {
    let vault = open_vault(state, caller)?;
    // Asked once, before the dialog and the audit record: the dialog, the log and the answer
    // all say the same thing. `false` while the vault is locked, when no dialog follows.
    let deletes_for_good = wanted.deletes_for_good(vault);
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    // The item as the request names it, until it is found.
    let asked = Target {
        name: match wanted {
            Wanted::Create(new, _) => new.name().to_owned(),
            Wanted::Edit { item, .. }
            | Wanted::Trash { item }
            | Wanted::Restore { item }
            | Wanted::Delete { item } => (*item).to_owned(),
        },
        id: None,
        purpose: wanted.purpose(deletes_for_good),
        reprompt: false,
    };
    check_unlocked(vault).map_err(|refusal| refuse(&asked, refusal))?;

    // Where a new item of an organization goes, resolved before the dialog that names it.
    let mut place = None;
    let (target, action, listed_folder, organization) = match wanted {
        Wanted::Create(new, asked_place) => {
            check_new_item(new).map_err(|refusal| refuse(&asked, refusal))?;
            place = asked_place
                .map(|to| collections::resolve(vault, to.organization, to.collections))
                .transpose()
                .map_err(|refusal| refuse(&asked, refusal))?;
            (asked, wanted.action(None, None, false), None, None)
        }
        Wanted::Edit { item, .. }
        | Wanted::Trash { item }
        | Wanted::Restore { item }
        | Wanted::Delete { item } => {
            if matches!(wanted, Wanted::Delete { .. }) {
                check_server_delete(vault, wanted.operation())
                    .map_err(|refusal| refuse(&asked, refusal))?;
            }
            // A restore and a permanent delete look among the trashed items only, every
            // other write outside them.
            let trashed = matches!(wanted, Wanted::Restore { .. } | Wanted::Delete { .. });
            let items = vault
                .service
                .items_matching(trashed, &may_be_named(item))
                .map_err(|error| refuse(&asked, Refusal::new("unavailable", error.to_string())))?;
            let found = find_item(&items, item, &|next| vault.command(next))
                .map_err(|refusal| refuse(&asked, refusal))?;
            let target = Target {
                name: shown_name(found).to_owned(),
                id: Some(found.id.clone()),
                purpose: asked.purpose,
                reprompt: found.reprompt,
            };
            check_type(found, wanted, vault.kind).map_err(|refusal| refuse(&target, refusal))?;
            if matches!(wanted, Wanted::Delete { .. }) {
                check_personal(found, wanted.operation())
                    .map_err(|refusal| refuse(&target, refusal))?;
            }
            let mut current = None;
            if let Wanted::Edit { changes, .. } = wanted {
                check_changes(found, *changes).map_err(|refusal| refuse(&target, refusal))?;
                if let Changes::SshKey(VaultSshKeyChanges { name: Some(new_name), .. }) = changes {
                    check_rename_keeps_entries(
                        shown_name(found),
                        new_name,
                        vault,
                        &state.config_in_effect(),
                    )
                    .map_err(|refusal| refuse(&target, refusal))?;
                }
                // The content an edit starts from has to read back as it is stored. Read
                // now, it also gives the dialog what an edit leaves as it is.
                current = Some(vault.service.editable_item(&found.id).map_err(|error| {
                    refuse(
                        &target,
                        Refusal::new(
                            "refused",
                            format!("(vault edit {:?}): {error}", shown_name(found)),
                        ),
                    )
                })?);
            }
            let mut action = wanted.action(Some(found), current.as_ref(), deletes_for_good);
            // Wiped now: the write reads the item again when it starts.
            drop(current);
            // A restored SSH key is served again at once, under the policy it carries: the
            // dialog shows which key and that policy, as for a new key, and a key that
            // would come back beside one the agent serves is refused first.
            if matches!(wanted, Wanted::Restore { .. }) && found.item_type == ItemType::SshKey {
                let operation = wanted.operation();
                let (key, public) = restored_ssh_key(operation, vault, &found.id)
                    .map_err(|refusal| refuse(&target, refusal))?;
                check_restored_key_free(operation, state, vault, &key)
                    .map_err(|refusal| refuse(&target, refusal))?;
                let config = state.config_in_effect();
                let scope = state.vault_scope(&config, vault);
                action = restore_ssh_key_action(&key, &public, &config, scope);
            }
            (target, action, found.folder.clone(), found.organization.clone())
        }
    };
    // Looked up before the dialog, so a folder the vault has no place for is refused before
    // the user is asked, and the dialog shows the folder as the vault names it.
    let folder = chosen_folder(vault, wanted).map_err(|refusal| refuse(&target, refusal))?;
    let action = match &folder {
        Some(chosen) => {
            let name = chosen.as_ref().map(|folder| folder.name.clone());
            let moves = matches!(wanted, Wanted::Create(..)) || name != listed_folder;
            if !moves
                && matches!(wanted, Wanted::Edit { changes, .. } if changes.touched() == [FOLDER_FIELD])
            {
                let refusal = Refusal::new(
                    "nothing-to-change",
                    format!(
                        "(vault edit {:?}): expected at least one field to change | received: \
                         the folder the item is in",
                        target.name
                    ),
                );
                return Err(refuse(&target, refusal));
            }
            if moves {
                with_change(action, prompt::LoginChange::Folder { folder: name })
            } else {
                action
            }
        }
        None => action,
    };
    let restores_a_key = matches!(action, prompt::Action::RestoreSshKey { .. });
    // The save reads the file again first, so it no longer sees what another program changed
    // while the user was asked: the content of the item is compared too, whether it goes to
    // the recycle bin or for good.
    let seen = (vault.kind == VaultKind::Keepass && matches!(wanted, Wanted::Trash { .. }))
        .then(|| {
            let item = Deletion::Item(target.id.as_deref().unwrap_or_default());
            SeenDeletion::take(vault, wanted.operation(), item)
        })
        .transpose()
        .map_err(|refusal| refuse(&target, refusal))?;

    let operation = wanted.operation();
    let approval = match &place {
        Some(place) => {
            let subject = place.subject(target.name.clone());
            approve_about(state, vault, caller, operation, action, subject, &target)?
        }
        None => approve(state, vault, caller, operation, action, organization, &target)?,
    };

    let id = target.id.as_deref().unwrap_or_default();
    // Checked again: a sync, a reload or another write may have come while the dialog was
    // open, bringing an item of that name or a key that is this one.
    if restores_a_key {
        let operation = wanted.operation();
        restored_ssh_key(operation, vault, id)
            .and_then(|(key, _)| check_restored_key_free(operation, state, vault, &key))
            .map_err(|refusal| records.refused_approved(&target, approval, refusal))?;
    }
    // The folder id an item is to take, when the write names a folder.
    let folder_id = folder.map(|chosen| chosen.map(|folder| folder.id));
    let written = match wanted {
        Wanted::Create(new, _) => {
            // Wiped when dropped, once the write is sent. The fields were checked before
            // the dialog, so building the item does not fail in practice.
            new.content().map_err(CheckedWriteError::Write).and_then(|mut item| {
                item.set_folder_id(folder_id.flatten());
                let plan = match &place {
                    Some(place) => PlannedWrite::CreateShared {
                        item: &item,
                        organization_id: &place.organization_id,
                        collection_ids: &place.collection_ids,
                    },
                    None => PlannedWrite::Create(&item),
                };
                write_approved(vault, &plan, Recheck::Skipped)
            })
        }
        Wanted::Edit { changes, .. } => {
            let change = |item: EditableItem| {
                let mut item = changes.apply(item)?;
                if let Some(folder_id) = &folder_id {
                    item.set_folder_id(folder_id.clone());
                }
                Ok(item)
            };
            write_approved(vault, &PlannedWrite::Edit { id, change: &change }, Recheck::Skipped)
        }
        // A database may be changed and read again while the dialog is open: a trash deletes
        // the way the dialog said it would, or not at all. A server's trash holds what it
        // takes, and a trash there goes through without a sync before it.
        Wanted::Trash { .. } => {
            let unchanged = || {
                check_deletes_as_shown(vault, wanted.operation(), &target.name, deletes_for_good)?;
                seen.as_ref().map_or(Ok(()), |seen| seen.check_unchanged(vault, wanted.operation()))
            };
            let recheck = if vault.kind == VaultKind::Keepass {
                Recheck::Unchanged(&unchanged)
            } else {
                Recheck::Skipped
            };
            write_approved(vault, &PlannedWrite::Trash { id }, recheck)
        }
        Wanted::Restore { .. } => {
            write_approved(vault, &PlannedWrite::Restore { id }, Recheck::Skipped)
        }
        // Nothing takes it back: the vault is synced first, and an item that another
        // client has restored meanwhile is left alone.
        Wanted::Delete { .. } => {
            let ids = [id.to_owned()];
            let unchanged = || check_still_trashed(vault, wanted.operation(), &ids);
            write_approved(
                vault,
                &PlannedWrite::Delete { ids: &ids },
                Recheck::Unchanged(&unchanged),
            )
        }
    };
    let written = records.settled(vault, wanted.operation(), &target, approval, written)?;
    // The answer and the key list show what the sync after the write brought: a restored
    // SSH key item is served again.
    state.rebuild_keys();
    let name = match wanted {
        Wanted::Edit { changes, .. } => changes.name().cloned().unwrap_or(target.name),
        Wanted::Create(..)
        | Wanted::Trash { .. }
        | Wanted::Restore { .. }
        | Wanted::Delete { .. } => target.name,
    };
    let done = Target {
        name,
        id: Some(written.item_id.clone()),
        purpose: target.purpose,
        reprompt: target.reprompt,
    };
    records.allowed(&done, approval);
    Ok(VaultWritten {
        item: done.name,
        item_id: written.item_id,
        sync_problem: written.sync_problem,
        deleted_for_good: deletes_for_good,
    })
}

/// What `cli_gate` asks before a write, and the approval the audit log records. A write
/// always asks: `none` releases values without a question, and is no permission to
/// change them.
pub(super) const fn write_question(gate: Gate) -> (prompt::Ask, &'static str) {
    match gate {
        Gate::None | Gate::Confirm => (prompt::Ask::Confirm, "confirm"),
        // The configuration refuses `passphrase` as `cli_gate`.
        Gate::Master | Gate::Passphrase => (prompt::Ask::MasterPassword, "master-password"),
    }
}

/// [`write_question`] for a write that does `action`, which asks for the master
/// password when it loosens the policy of an SSH key, as `chaveiro ssh-set-policy` does: a
/// click must not hand out what only the password should.
fn write_question_for(gate: Gate, action: &prompt::Action) -> (prompt::Ask, &'static str) {
    // A key derivation that costs less to guess at is asked about like a looser key policy.
    if let prompt::Action::ChangeDatabaseSettings { changes } = action
        && changes.iter().any(|change| change.loosens)
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    // Every secret of the vault leaves it: a click is never enough.
    if matches!(action, prompt::Action::ExportItems { .. }) {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    // A new SSH key is served to every program that asks the agent: a click is not enough
    // to add keys from a file.
    if let prompt::Action::ImportItems { counts, .. } = action
        && counts.ssh_keys > 0
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    let changes = match action {
        prompt::Action::SaveItem { changes, .. } | prompt::Action::SaveLogin { changes, .. } => {
            changes.as_slice()
        }
        _ => &[],
    };
    if changes
        .iter()
        .any(|change| matches!(change, prompt::LoginChange::Policy { loosens: true, .. }))
    {
        return (prompt::Ask::MasterPassword, "master-password");
    }
    write_question(gate)
}

/// Asks the user about `operation`, on `target`, as `action` describes it. Returns the
/// approval for the audit log, or the error the client gets, after recording a refusal
/// worth recording.
fn approve(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    operation: &str,
    action: prompt::Action,
    organization: Option<String>,
    target: &Target,
) -> Result<&'static str, ControlError> {
    let item = target.name.clone();
    // An organization's item is named with it: the change reaches its other members.
    let subject = match organization {
        Some(organization) => prompt::Subject::OrganizationItem { item, organization },
        None => prompt::Subject::VaultItem { item },
    };
    approve_about(state, vault, caller, operation, action, subject, target)
}

/// [`approve`] for a write about something that is not an item: `subject` is what the
/// dialog names, and `target` what the audit log does.
pub(super) fn approve_about(
    state: &DaemonState,
    vault: &OpenVault,
    caller: &Caller<'_>,
    operation: &str,
    action: prompt::Action,
    subject: prompt::Subject,
    target: &Target,
) -> Result<&'static str, ControlError> {
    // As the official clients do before they edit a protected item.
    let gate = if target.reprompt { Gate::Master } else { state.vault_cli_gate(&vault.name) };
    let (mut ask, mut approval) = write_question_for(gate, &action);
    // A terminal never answers yes or no: the master password stands in for the click.
    if ask == prompt::Ask::Confirm
        && state.agent.prompter_with(caller.terminal) == Prompter::Terminal
    {
        (ask, approval) = (prompt::Ask::MasterPassword, "master-password");
    }
    let question = caller.question(
        ask,
        subject,
        action,
        state.vault_name_for_dialog(vault),
        vault.service.unapproved_source().filter(|_| ask == prompt::Ask::MasterPassword),
    );
    let outcome =
        state.agent.ask_question(question, caller.terminal, caller.hung_up, &mut |response| {
            match ask {
                prompt::Ask::MasterPassword => judge_master_password(vault, response),
                _ => Judgement::Accept,
            }
        });
    if outcome == QuestionOutcome::Accepted {
        return Ok(approval);
    }
    record_question(state, &outcome, |outcome| write_event(caller, outcome, target));
    let wanted_answer =
        if ask == prompt::Ask::Confirm { "an approval" } else { "the master password" };
    let asker = state.agent.prompter_with(caller.terminal);
    Err(not_answered(operation, wanted_answer, outcome, asker))
}

/// The audit reason and the client's error for a write the server or the client refused.
/// Each says what to do next, in the commands the source has: a database file has no
/// `vault sync`, the agent follows the file by itself. `keyring_problem` is
/// [`VaultService::keyring_problem`](super::VaultService::keyring_problem): a login that is
/// wanted while it is set is not the server's doing.
pub(super) fn write_failure(
    operation: &str,
    server: &str,
    kind: VaultKind,
    keyring_problem: Option<&str>,
    error: &WriteError,
    command: VaultCommand<'_>,
) -> (&'static str, ControlError) {
    let failed = |message: String| ControlError::new(ErrorCode::Failed, message);
    // The server asked for nothing: the keyring that may hold the session was not in use.
    if let (WriteError::LoginRequired(reason), Some(problem)) = (error, keyring_problem) {
        return (
            "keyring-unavailable",
            failed(format!(
                "({operation}): expected a stored session | received: {reason}; {}, then run \
                 the command again",
                keyring_advice(problem, &command("login"))
            )),
        );
    }
    let is_file = kind == VaultKind::Keepass;
    match error {
        WriteError::Conflict(reason) if is_file => (
            "conflict",
            failed(format!(
                "({operation}): {reason}; the agent reads the file again by itself, then run \
                 the command again"
            )),
        ),
        WriteError::Conflict(reason) => (
            "conflict",
            failed(format!(
                "({operation}): {reason}; {} brings the newer item, then run the command \
                 again",
                command("sync")
            )),
        ),
        WriteError::ItemMissing(reason) => (
            "item-missing",
            failed(format!(
                "({operation}): {reason}; {} shows what is left",
                command(if is_file { "list" } else { "sync" })
            )),
        ),
        // Locked or logged out while the user was being asked; nothing was sent.
        WriteError::NotUnlocked(ClosedVault::LoggedOut, reason) => {
            // A database file has no login: it is the file that cannot be read.
            let next = if is_file { "make the file readable".to_owned() } else { command("login") };
            (
                "logged-out",
                ControlError::new(
                    ErrorCode::VaultLoggedOut,
                    format!(
                        "({operation}): {reason}; nothing was written; {next} first, then run \
                         the command again"
                    ),
                ),
            )
        }
        WriteError::NotUnlocked(ClosedVault::Locked, reason) => (
            "vault-locked",
            ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "({operation}): {reason}; nothing was written; {} first, then run the command \
                     again",
                    command("unlock")
                ),
            ),
        ),
        WriteError::Refused(reason) => ("refused", failed(format!("({operation}): {reason}"))),
        WriteError::AmbiguousFolder(reason) => {
            ("ambiguous-folder", failed(format!("({operation}): {reason}")))
        }
        WriteError::LoginRequired(reason) => (
            "login-required",
            failed(format!(
                "({operation}): expected a session {server} accepts | received: {reason}; \
                 {} starts a new one, then run the command again",
                command("login")
            )),
        ),
        WriteError::OutcomeUnknown(reason) => (
            "outcome-unknown",
            failed(format!(
                "({operation}): {reason}; run {} and look before trying again, so that nothing is \
                 saved twice",
                command("sync")
            )),
        ),
        WriteError::Unavailable(reason) => (
            "unavailable",
            failed(format!(
                "({operation}): {reason}; if the write may have gone through, \
                 {} and look before trying again",
                command(if is_file { "list" } else { "sync" })
            )),
        ),
    }
}

#[cfg(test)]
mod tests;
