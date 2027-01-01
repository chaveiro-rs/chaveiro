// SPDX-License-Identifier: GPL-3.0-or-later

//! Changes to the entries of a KeePass database, and how they reach the file.
//!
//! A write is one [`Change`] of the editor, made field by field (see `mapping`). It is
//! planned under the account, which checks it applies to the entries held in memory, and
//! sent without the account, because saving derives the key again and that takes as long as
//! an unlock. The account keeps no editor: the write takes the file as it was read and the
//! key of that read, unsealed, and the send half opens an editor from them and drops it once
//! the file is saved. Decrypting and parsing the file is no work done under the account.
//!
//! What the send half does, in order, and what each step protects:
//!
//! 1. Reads the file as it is and hashes it. If the bytes are the ones the account read, the
//!    change is applied to what the account holds. If they are not, another program saved
//!    meanwhile: the file is opened with the same key and the change is replayed on *it*,
//!    which keeps what the other program did. A change that touches what the other program
//!    also changed is refused, with nothing written ([`Editor::apply_over`] has the rule).
//! 2. Saves under new seeds, writes the result beside the database and flushes it.
//! 3. Opens that copy again with the reader and checks it holds the entries it should.
//! 4. Looks at the database file once more: if its size, time or identity moved since step 1
//!    the write is refused, so a program that saved during the derivation is not overwritten
//!    unseen.
//! 5. Puts the copy in place by a rename that keeps the file's permissions and, on Windows,
//!    its access list. Any failure before this leaves the database as it was.
//!
//! One gap stays: a program that saves between step 4 and the rename is overwritten. There is
//! no lock to close it, because KeePass clients do not take one. The window is the time of a
//! rename; the account reads the file back afterwards and says when it is not the one it
//! wrote.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use chaveiro_core::kdf::KdfCost;
use chaveiro_core::timestamp::parse_rfc3339_utc;
use chaveiro_core::vault_item::ItemType;
use chaveiro_kdbx::{
    Applied, Argon2Variant, Change, Cipher, CompositeKey, Compression, Context, Difference,
    EarlierVersion, EditError, Editor, EntryEdit, GroupEdit, GroupSummary, Header, KdbxError, Kdf,
    NewEntry, NewField, NewGroup, ParseLimits, Saved, SettingsEdit, Uuid,
};
use chaveiro_platform::file_identity::FileStamp;
use chaveiro_platform::safe_replace::{
    ReplaceSteps, files_left_behind, replace_file, resolve_link,
};
use chaveiro_proto::VaultHistoryField;
use sha2::{Digest, Sha256};

use super::backup::{Backups, When};
use super::entries::{ReadEntries, field_references};
use super::mapping::{
    id_of_uuid, login_edit, login_of, new_login, new_note, new_ssh_key, note_edit, note_of,
    refused, uuid_of_id,
};
use super::move_check::{entry_parts, is_passkey_string};
use super::typed::{card_edit, card_of, identity_edit, identity_of, new_card, new_identity};
use super::{
    FileRead, KeePassAccount, KeePassLocation, OpenedFile, ReadForWrite, accepted_cost, cost_of,
    in_database, open_transformed, read_database_file, read_only_reason, stamp_of,
    transform_limits, unix_now,
};
use crate::vault::transfer::{ImportedItem, ItemContent};
use crate::vault::{
    BinFolder, ChosenFolder, DatabaseSettings, Deletion, EditableItem, FolderListing, FolderWrite,
    HistoryVersion, HistoryWrite, ItemExtras, OldValuesKept, SentWrite, SettingsWrite, SyncError,
    VaultDatabaseWriting, VaultError, VaultWrite, VaultWriting, WriteDone, WriteError, WriteSend,
};

impl VaultWriting for KeePassAccount {
    fn folders(&self) -> Result<Vec<FolderListing>, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault folders): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let editable =
            unlocked.editable.as_ref().map_err(|reason| WriteError::Refused(reason.clone()))?;
        Ok(folder_listings(&editable.groups))
    }

    fn start_folder_write(&mut self, write: FolderWrite<'_>) -> Result<WriteSend, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault folders): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let editable =
            unlocked.editable.as_ref().map_err(|reason| WriteError::Refused(reason.clone()))?;
        // Drawn here, so that the write made again on a newer file makes the same group.
        let new = random_uuid()?;
        let planned = plan_folder(&editable.groups, write, new)?;
        let item_id = match write {
            FolderWrite::Create { .. } => id_of_uuid(new),
            FolderWrite::Rename { id, .. }
            | FolderWrite::Move { id, .. }
            | FolderWrite::Remove { id }
            | FolderWrite::Restore { id } => id.to_owned(),
        };
        self.start_planned(vec![planned], item_id)
    }

    fn editable_item(&self, item_id: &str) -> Result<EditableItem, VaultError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(VaultError::Unavailable(
                "(vault item): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let (item_type, entry) = unlocked.entries.typed_entry(item_id)?;
        let entry = &entry;
        match item_type {
            ItemType::Login => Ok(EditableItem::Login(login_of(entry))),
            ItemType::SecureNote => Ok(EditableItem::Note(note_of(entry))),
            ItemType::Card => Ok(EditableItem::Card(card_of(entry))),
            ItemType::Identity => Ok(EditableItem::Identity(Box::new(identity_of(entry)))),
            // Its strings only: the attachments are never read for an edit.
            ItemType::SshKey => Ok(EditableItem::SshKey(note_of(entry))),
            other => Err(VaultError::Unavailable(format!(
                "(vault item {item_id}): expected a login, a secure note, a card, an identity or \
                 an SSH key | received: {other:?}"
            ))),
        }
    }

    /// The attachments and tags come from what the account holds; the history only from
    /// the file, which is opened for it (decrypted and parsed, no key derived): the read
    /// keeps no history. Only a move asks, once.
    fn item_extras(&self, item_id: &str) -> Result<ItemExtras, VaultError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(VaultError::Unavailable(
                "(vault item): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let (attachments, tags) = unlocked.entries.attachments_and_tags(item_id)?;
        let uuid =
            uuid_of_id(item_id).map_err(|error| VaultError::Unavailable(error.to_string()))?;
        let editor =
            unlocked.for_write().and_then(|read| read.open()).map_err(VaultError::Unavailable)?;
        let settings = editor.settings_of(uuid);
        // Every string opened, as an edit's read opens them, and wiped when dropped.
        let (item_type, entry) = unlocked.entries.typed_entry(item_id)?;
        let key = unlocked.entries.key_facts(item_id)?;
        let parts = entry_parts(&entry, item_type, &editor.customized_elements(uuid), key.as_ref());
        let passkeys = usize::from(entry.fields.iter().any(|field| is_passkey_string(&field.key)));
        Ok(ItemExtras {
            attachments,
            passkeys,
            history: editor.history_of(uuid).len(),
            tags,
            expires: settings.expires,
            auto_type: settings.auto_type_customized,
            uncarried: parts.uncarried,
            referenced_by: unlocked.entries.references_to(item_id)?,
            settings: parts.left_behind,
            ..ItemExtras::default()
        })
    }

    fn extras_of(&self, item_ids: &[&str]) -> Result<Vec<ItemExtras>, VaultError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(VaultError::Unavailable(
                "(vault items): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let editor =
            unlocked.for_write().and_then(|read| read.open()).map_err(VaultError::Unavailable)?;
        let history = editor.history_counts();
        item_ids
            .iter()
            .map(|item_id| {
                let (attachments, _) = unlocked.entries.attachments_and_tags(item_id)?;
                let uuid = uuid_of_id(item_id)
                    .map_err(|error| VaultError::Unavailable(error.to_string()))?;
                let (_, entry) = unlocked.entries.typed_entry(item_id)?;
                Ok(ItemExtras {
                    attachments,
                    passkeys: usize::from(
                        entry.fields.iter().any(|field| is_passkey_string(&field.key)),
                    ),
                    history: history.get(&uuid).copied().unwrap_or_default(),
                    ..ItemExtras::default()
                })
            })
            .collect()
    }

    /// Plans the create, or the update of an entry, as a write would, against the entries and
    /// groups as read, and refuses a URI with a match type, which an entry has no place for:
    /// the mapping keeps the address alone.
    fn check_create(&self, write: VaultWrite<'_>) -> Result<(), WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault write): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let editable =
            unlocked.editable.as_ref().map_err(|reason| WriteError::Refused(reason.clone()))?;
        if let VaultWrite::CreateLogin(login)
        | VaultWrite::UpdateLogin { item: login, .. }
        | VaultWrite::UpdateLoginWithEarlierPassword { item: login, .. } = write
            && let Some(uri) = login.uris.iter().find(|uri| uri.match_type.is_some())
        {
            return Err(refused(
                &format!("URI {:?}", uri.uri.as_deref().unwrap_or_default()),
                "a URI matched as the user's default, since a KeePass entry keeps no match type",
                "one with a match type of its own",
            ));
        }
        let (planned, _) = plan(&unlocked.entries, write)?;
        planned.changes_on(&editable.groups).map_err(edit_failure)?;
        Ok(())
    }

    /// The strings of the entry the create would add that hold `{REF:`: KeePass would show
    /// another entry's value in their place.
    fn field_references_in(&self, write: VaultWrite<'_>) -> Result<Vec<String>, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault write): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let (planned, _) = plan(&unlocked.entries, write)?;
        Ok(match &planned.change {
            Change::Add(entry) => entry
                .fields
                .iter()
                .filter(|field| field_references(&field.value).next().is_some())
                .map(|field| field.key.clone())
                .collect(),
            // An update: only the strings it writes are the caller's to vouch for.
            Change::Edit { edit, .. } => edit
                .set_fields
                .iter()
                .filter(|field| field_references(&field.value).next().is_some())
                .map(|field| field.key.clone())
                .collect(),
            _ => Vec::new(),
        })
    }

    fn trash_deletes_for_good(&self) -> bool {
        // The editor's own answer, the one `Change::Remove` acts on. A database that cannot
        // be edited refuses the write, so nothing is deleted whatever this says.
        self.unlocked
            .as_ref()
            .and_then(|unlocked| unlocked.editable.as_ref().ok())
            .is_some_and(|editable| editable.remove_deletes_for_good)
    }

    fn old_values_kept(&self, id: &str, earlier_password: Option<&str>) -> OldValuesKept {
        // A file or an id that does not open refuses the write, whatever this says.
        let kept = self
            .unlocked
            .as_ref()
            .and_then(|unlocked| unlocked.for_write().and_then(|read| read.open()).ok())
            .zip(uuid_of_id(id).ok())
            .is_some_and(|(editor, uuid)| editor.edit_keeps_old_values(uuid, earlier_password));
        if kept { OldValuesKept::Every } else { OldValuesKept::Nothing }
    }

    /// A folder is a group path. Groups the path does not have yet are made by the write,
    /// so only a path that cannot be a group, or one into the recycle bin, is refused.
    fn folder(&self, name: &str) -> Result<ChosenFolder, WriteError> {
        let path = folder_path(name)?;
        let joined = path.join("/");
        let editable = self.unlocked.as_ref().and_then(|unlocked| unlocked.editable.as_ref().ok());
        if let Some(editable) = editable {
            // The spare identifiers are never used: nothing is applied here.
            let placement = Placement { spare: vec![Uuid::from_bytes([0; 16]); path.len()], path };
            placement.resolve(&editable.groups).map_err(edit_failure)?;
        }
        Ok(ChosenFolder { id: joined.clone(), name: joined })
    }

    fn check_import(&self, item: &ImportedItem) -> Result<(), WriteError> {
        let content = in_group(item)?;
        self.check_create(content.create())?;
        if !self.field_references_in(content.create())?.is_empty() {
            return Err(WriteError::Refused(
                "(vault import): expected text KeePass shows as it is | received: a field \
                 reference"
                    .to_owned(),
            ));
        }
        Ok(())
    }

    fn has_folder(&self, name: &str) -> bool {
        let Ok(path) = folder_path(name) else { return false };
        self.unlocked
            .as_ref()
            .and_then(|unlocked| unlocked.editable.as_ref().ok())
            .is_some_and(|editable| editable.groups.iter().any(|group| group.path == path))
    }

    /// Every item is planned against the entries as read, and the whole list is applied
    /// before the one save.
    fn start_import(&mut self, items: &[ImportedItem]) -> Result<WriteSend, WriteError> {
        if self.unlocked.is_none() {
            return Err(WriteError::NotUnlocked(
                "(vault import): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let planned = items.iter().map(plan_import).collect::<Result<Vec<_>, WriteError>>()?;
        self.start_planned(planned, String::new())
    }

    fn start_write(&mut self, write: VaultWrite<'_>) -> Result<WriteSend, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault write): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let (planned, item_id) = plan(&unlocked.entries, write)?;
        self.start_planned(vec![planned], item_id)
    }

    fn finish_write(&mut self, sent: SentWrite) -> Result<WriteDone, WriteError> {
        let Some(SentSave { generation, item_id, landed }) = sent.into_inner::<SentSave>() else {
            return Err(WriteError::Unavailable(
                "(write result): expected what this database's own write sent | received: \
                 something else"
                    .to_owned(),
            ));
        };
        let Landed { opened, notice } = landed?;
        let synced = match (opened, notice) {
            (_, Some(notice)) => Err(SyncError::Unavailable(notice)),
            // Nothing was written, and the file is what the account holds.
            (None, None) => Ok(Vec::new()),
            (Some(opened), None) => match &self.unlocked {
                Some(unlocked) if generation == self.generation => unlocked
                    .composite_key()
                    .and_then(|key| self.take(opened, key))
                    .map_err(SyncError::Unavailable),
                _ => Err(SyncError::Superseded(
                    "(database write): expected the vault as it was when the write started | \
                     received: locked or unlocked again since; the file holds the write"
                        .to_owned(),
                )),
            },
        };
        Ok(WriteDone { item_id, synced })
    }
}

impl VaultDatabaseWriting for KeePassAccount {
    fn start_empty_trash(&mut self) -> Result<WriteSend, WriteError> {
        if self.unlocked.is_none() {
            return Err(WriteError::NotUnlocked(
                "(vault trash): expected an unlocked vault | received: locked".to_owned(),
            ));
        }
        // The bin is looked up in whichever file the write lands in, so nothing of it is
        // planned here: the editor empties the bin it finds, and refuses when another
        // program changed what is in it since the file was read.
        self.start_planned(
            vec![Planned { change: Change::EmptyRecycleBin, place: None }],
            String::new(),
        )
    }

    fn deletion_digest(
        &self,
        deletion: Deletion<'_>,
        key: &[u8; 32],
    ) -> Result<[u8; 32], WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault write): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        // Refused as a write of such a database is.
        if let Err(reason) = &unlocked.editable {
            return Err(WriteError::Refused(reason.clone()));
        }
        let editor =
            unlocked.for_write().and_then(|read| read.open()).map_err(WriteError::Unavailable)?;
        match deletion {
            Deletion::Item(id) => editor.entry_digest(uuid_of_id(id)?, key).ok_or_else(|| {
                WriteError::ItemMissing(format!(
                    "({deletion:?}): expected it in the database | received: none"
                ))
            }),
            Deletion::Folder(id) => editor.group_digest(uuid_of_id(id)?, key).map_err(edit_failure),
            Deletion::RecycleBin => editor.recycle_bin_digest(key).map_err(edit_failure),
        }
    }

    /// What each earlier version differs in, read from the file opened for it: the strings
    /// are compared in place and only their names come out. The open editor is wiped when
    /// it is dropped at the end of the call.
    fn history(&self, item_id: &str) -> Result<Vec<HistoryVersion>, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault history): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let uuid = uuid_of_id(item_id)?;
        let editor =
            unlocked.for_write().and_then(|read| read.open()).map_err(WriteError::Unavailable)?;
        editor.check_entry_id(uuid).map_err(edit_failure)?;
        Ok(editor
            .history_differences(uuid)
            .into_iter()
            .map(|version| HistoryVersion {
                saved: version.modified,
                differs: version.differs.into_iter().map(history_field_of).collect(),
            })
            .collect())
    }

    fn start_history_write(&mut self, write: HistoryWrite<'_>) -> Result<WriteSend, WriteError> {
        if self.unlocked.is_none() {
            return Err(WriteError::NotUnlocked(
                "(vault history): expected an unlocked vault | received: locked".to_owned(),
            ));
        }
        let (id, change) = match write {
            HistoryWrite::Restore { id, index } => {
                (id, Change::RestoreHistory { uuid: uuid_of_id(id)?, index })
            }
            HistoryWrite::Remove { id, index } => {
                (id, Change::RemoveHistory { uuid: uuid_of_id(id)?, index })
            }
        };
        // The entry was looked up by the caller. The editor refuses one the file no longer
        // has, or one in the recycle bin, when the change is applied to the file as it is.
        self.start_planned(vec![Planned { change, place: None }], id.to_owned())
    }

    fn database_settings(&self) -> Result<DatabaseSettings, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(database settings): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        let editor =
            unlocked.for_write().and_then(|read| read.open()).map_err(WriteError::Unavailable)?;
        settings_of(&editor)
    }

    fn start_settings_write(&mut self, write: SettingsWrite<'_>) -> Result<WriteSend, WriteError> {
        if self.unlocked.is_none() {
            return Err(WriteError::NotUnlocked(
                "(database settings): expected an unlocked vault | received: locked".to_owned(),
            ));
        }
        let edit = settings_edit_of(write)?;
        // Applied to the file as it is when the write lands, and replayed over another
        // program's save by the editor's rule: a setting they changed to something else is
        // a conflict, one they changed to what is wanted adds nothing.
        self.start_planned(
            vec![Planned { change: Change::EditSettings(edit), place: None }],
            String::new(),
        )
    }
}

impl KeePassAccount {
    /// The send half of one planned change, for an entry write and a folder write alike.
    /// `item_id` is what the write reports having changed: an item's id, or a folder's.
    fn start_planned(
        &mut self,
        planned: Vec<Planned>,
        item_id: String,
    ) -> Result<WriteSend, WriteError> {
        let Some(unlocked) = &self.unlocked else {
            return Err(WriteError::NotUnlocked(
                "(vault write): expected an unlocked vault | received: locked".to_owned(),
            ));
        };
        // The file may have been made read-only since the controls were offered.
        if let Some(reason) = read_only_reason(&self.location.database) {
            return Err(WriteError::Refused(reason));
        }
        let editable = match &unlocked.editable {
            Ok(editable) => editable,
            Err(reason) => return Err(WriteError::Refused(reason.clone())),
        };
        let context = Context { now: unix_seconds(), spare_uuid: random_uuid()? };
        // Worked out here against the groups as read, so a folder the write cannot use is
        // refused now, before anything is derived. The entry was checked by `plan`.
        changes_of(&planned, &editable.groups).map_err(edit_failure)?;
        // The keys only: the file is decrypted and parsed in the send half, which runs
        // without the account, and dropped once saved.
        let source = unlocked.for_write().map_err(WriteError::Unavailable)?;
        let key = unlocked.composite_key().map_err(WriteError::Unavailable)?;
        let job = SaveJob {
            generation: self.generation,
            location: self.location.clone(),
            key,
            source,
            planned,
            context,
            read: unlocked.file,
            steps: Arc::clone(&self.replace_steps),
            backups: self.backups.clone(),
            item_id,
        };
        Ok(Box::new(move || SentWrite::new(job.send())))
    }
}

/// What the account sends to the thread that saves.
struct SaveJob {
    generation: u64,
    location: KeePassLocation,
    key: CompositeKey,
    /// The database as the account read it, still to open: what the change is made against.
    source: ReadForWrite,
    planned: Vec<Planned>,
    context: Context,
    /// What the file was when the account read it.
    read: FileRead,
    steps: Arc<dyn ReplaceSteps + Send + Sync>,
    backups: Option<Arc<Backups>>,
    item_id: String,
}

/// What the send half brings back for [`VaultWriting::finish_write`].
struct SentSave {
    generation: u64,
    item_id: String,
    landed: Result<Landed, WriteError>,
}

/// How a write that did not fail ended.
pub(super) struct Landed {
    /// The file as it is now, when it is not what the account holds: the one written, or a
    /// newer one the change had nothing to add to.
    pub(super) opened: Option<OpenedFile>,
    /// What the account says the write did not settle, when it did not.
    pub(super) notice: Option<String>,
}

impl SaveJob {
    fn send(self) -> SentSave {
        let landed = self.save();
        SentSave { generation: self.generation, item_id: self.item_id, landed }
    }

    fn save(&self) -> Result<Landed, WriteError> {
        let database = &self.location.database;
        let OnDisk { path, bytes, stamp } = read_on_disk(database)?;
        let unchanged = <[u8; 32]>::from(Sha256::digest(&bytes)) == self.read.digest;
        let mut base = self.source.open().map_err(nothing_written)?;

        let to_save = if unchanged {
            let changes = changes_of(&self.planned, &base.groups()).map_err(edit_failure)?;
            match apply_all(&mut base, &changes, &self.context).map_err(edit_failure)? {
                Applied::Changed => base,
                // The change set what the entries already hold.
                Applied::Unchanged => return Ok(Landed { opened: None, notice: None }),
            }
        } else {
            match self.replay_on(&base, &bytes, stamp)? {
                Replayed::Merged(editor) => editor,
                Replayed::NothingToAdd(opened) => {
                    return Ok(Landed { opened: Some(*opened), notice: None });
                }
            }
        };

        let saved =
            to_save.save(&self.key, &transform_limits(), &mut fill_random).map_err(|error| {
                WriteError::Unavailable(format!(
                    "{}; nothing was written",
                    in_database(database, &error)
                ))
            })?;
        let when = When::OncePerUnlock { generation: self.generation };
        back_up(self.backups.as_deref(), &bytes, when)?;
        let place = SavePlace { location: &self.location, path: &path, stamp };
        place.put_in_place(&to_save, saved, self.steps.as_ref())
    }

    /// The change replayed on the file `bytes`, which another program saved after the
    /// account read `base`.
    fn replay_on(
        &self,
        base: &Editor,
        bytes: &[u8],
        stamp: FileStamp,
    ) -> Result<Replayed, WriteError> {
        let database = &self.location.database;
        let unreadable = |error: KdbxError| newer_file_failure(database, &error);
        let header = Header::parse(bytes).map_err(unreadable)?;
        let cost = accepted_cost(&header, self.location.accept_weak_kdf)
            .map_err(|reason| WriteError::Unavailable(format!("{reason}; nothing was written")))?;
        let transformed = header.transform(&self.key, &transform_limits()).map_err(unreadable)?;
        let mut theirs = Editor::open(bytes, &header, &transformed, &ParseLimits::default())
            .map_err(unreadable)?;
        // The folder is looked up again in the newer file: a group another program made
        // meanwhile is used rather than made twice.
        let replayed = changes_of(&self.planned, &theirs.groups())
            .and_then(|changes| apply_all_over(&mut theirs, base, &changes, &self.context));
        match replayed {
            Ok(Applied::Changed) => Ok(Replayed::Merged(theirs)),
            Ok(Applied::Unchanged) => {
                let opened = open_transformed(bytes, &header, transformed, cost, stamp)
                    .map_err(unreadable)?;
                Ok(Replayed::NothingToAdd(Box::new(opened)))
            }
            Err(EditError::Conflict(reason)) => Err(WriteError::Conflict(format!(
                "(database {}): {reason}; nothing was written",
                database.display()
            ))),
            Err(other) => Err(edit_failure(other)),
        }
    }
}

/// The database file as a save finds it: where it really is (a link resolved), its bytes
/// and its stamp.
pub(super) struct OnDisk {
    pub(super) path: PathBuf,
    pub(super) bytes: Vec<u8>,
    pub(super) stamp: FileStamp,
}

/// Reads the database at `database` for a save, through a link to where it lives.
pub(super) fn read_on_disk(database: &Path) -> Result<OnDisk, WriteError> {
    let unavailable = |reason: String| WriteError::Unavailable(reason);
    let path = resolve_link(database)
        .map_err(|error| {
            unavailable(format!(
                "(database {}): expected a file that can be written | received: {error}; \
                 nothing was written",
                database.display()
            ))
        })?
        .ok_or_else(|| {
            unavailable(format!(
                "(database {}): expected the file that was read | received: no file; \
                 nothing was written",
                database.display()
            ))
        })?;
    let (bytes, stamp) = read_database_file(&path)
        .map_err(|reason| unavailable(format!("{reason}; nothing was written")))?;
    Ok(OnDisk { path, bytes, stamp })
}

/// Copies `bytes`, the database about to be replaced, to `backups`.
///
/// # Errors
/// The copy could not be written, and nothing else was: a save goes on only over a copy.
pub(super) fn back_up(
    backups: Option<&Backups>,
    bytes: &[u8],
    when: When,
) -> Result<(), WriteError> {
    let Some(backups) = backups else { return Ok(()) };
    backups.before_save(bytes, when, SystemTime::now()).map_err(|error| {
        WriteError::Unavailable(format!(
            "(database backup in {}): expected a copy before the change | received: {error}; \
             nothing was written (`backups = 0` in the vault's table saves without one)",
            backups.directory().display()
        ))
    })
}

/// Where a save goes: the database of `location`, really at `path`, which was `stamp` when
/// the save read it.
pub(super) struct SavePlace<'a> {
    pub(super) location: &'a KeePassLocation,
    pub(super) path: &'a Path,
    pub(super) stamp: FileStamp,
}

impl SavePlace<'_> {
    /// Steps 2 to 5 of the module's list: writes `saved`, the save of `to_save`, beside the
    /// database, opens it again with the key the save made, checks it holds the entries of
    /// `to_save` and that nobody saved the database since it was read, and puts it in place.
    pub(super) fn put_in_place(
        &self,
        to_save: &Editor,
        saved: Saved,
        steps: &dyn ReplaceSteps,
    ) -> Result<Landed, WriteError> {
        let (database, path, stamp) = (&self.location.database, self.path, self.stamp);
        let unavailable = |reason: String| WriteError::Unavailable(reason);
        let Saved { bytes: saved_bytes, transformed } = saved;
        let written = <[u8; 32]>::from(Sha256::digest(&saved_bytes));
        let mut checked: Option<OpenedFile> = None;
        // Moved into the copy's read once, not copied: the check runs once.
        let mut transformed = Some(transformed);
        let replaced = replace_file(path, &saved_bytes, steps, &mut |copy| {
            // The copy as the disk holds it, opened by the same reader that opens the
            // database: a save that cannot be read back is never put in place.
            let (read_back, copy_stamp) = read_database_file(copy).map_err(io::Error::other)?;
            if <[u8; 32]>::from(Sha256::digest(&read_back)) != written {
                return Err(io::Error::other(
                    "(saved copy): expected the bytes that were written | received: other bytes",
                ));
            }
            let header = Header::parse(&read_back).map_err(io::Error::other)?;
            let cost =
                accepted_cost(&header, self.location.accept_weak_kdf).map_err(io::Error::other)?;
            let transformed = transformed.take().ok_or_else(|| {
                io::Error::other("(saved copy): expected the key of its save | received: none left")
            })?;
            let opened = open_transformed(&read_back, &header, transformed, cost, copy_stamp)
                .map_err(|error| io::Error::other(format!("(saved copy): {error}")))?;
            let reread = opened.editor.as_ref().map_err(|reason| {
                io::Error::other(format!(
                    "(saved copy): expected a database to edit | received: {reason}"
                ))
            })?;
            if reread.entry_uuids() != to_save.entry_uuids() {
                return Err(io::Error::other(
                    "(saved copy): expected the entries that were saved | received: others",
                ));
            }
            // The last look at the file: nobody replaced it since it was read.
            if stamp_of(path) != Some(stamp) {
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!(
                        "(database {}): expected the file as it was read | received: a file \
                         another program saved meanwhile",
                        database.display()
                    ),
                ));
            }
            checked = Some(opened);
            Ok(())
        });
        if let Err(error) = replaced {
            // A replacement that stopped half way says where the copies are; claiming the
            // file is unchanged then would send the user to a path that holds nothing.
            let refused = if files_left_behind(&error).is_some() {
                error.to_string()
            } else {
                format!("{error}; the database file is unchanged")
            };
            return Err(if error.kind() == io::ErrorKind::ResourceBusy {
                WriteError::Conflict(refused)
            } else {
                unavailable(refused)
            });
        }
        let Some(mut opened) = checked else {
            return Err(unavailable(
                "(database write): expected the saved copy to be checked | received: it was not"
                    .to_owned(),
            ));
        };
        // The stamp of the file as it is now, with the bytes that are in it: the next write
        // compares against those.
        match read_database_file(path) {
            Ok((now, now_stamp)) if <[u8; 32]>::from(Sha256::digest(&now)) == written => {
                opened.stamp = now_stamp;
                Ok(Landed { opened: Some(opened), notice: None })
            }
            _ => Ok(Landed {
                opened: None,
                notice: Some(format!(
                    "(database {}): expected the file chaveiro saved | received: another file; \
                     another program saved right after, so the write may not be in it; \
                     `chaveiro vault list` shows what is",
                    database.display()
                )),
            }),
        }
    }
}

/// Why the file as the account read it did not open for a save, in words that say nothing
/// was written.
pub(super) fn nothing_written(reason: String) -> WriteError {
    WriteError::Unavailable(format!("{reason}; nothing was written"))
}

/// Why a file another program saved cannot be written over, in words that say nothing was.
pub(super) fn newer_file_failure(database: &Path, error: &KdbxError) -> WriteError {
    if error.is_wrong_key() {
        return WriteError::Unavailable(format!(
            "(database {}): expected the file to open with the password that unlocked it | \
             received: a file saved under another password or key file; nothing was written, \
             lock the vault and unlock it with the new one",
            database.display()
        ));
    }
    WriteError::Unavailable(format!("{}; nothing was written", in_database(database, error)))
}

/// What replaying a change on a newer file gave.
enum Replayed {
    /// The newer file with the change made: to be saved.
    Merged(Editor),
    /// The newer file already holds what the change sets; it is adopted as it is.
    NothingToAdd(Box<OpenedFile>),
}

/// A write as the editor makes it: one change, and, when the write puts the entry in a
/// group, where. The groups of that path are looked up in whichever file the write lands
/// in, the one read or a newer one another program saved, so the changes are worked out
/// per file by [`Planned::changes_on`].
struct Planned {
    change: Change,
    place: Option<Placement>,
}

/// The group an entry goes in: its path below the root group, and the identifiers of the
/// groups the path may need made, one per part, drawn ahead.
struct Placement {
    path: Vec<String>,
    spare: Vec<Uuid>,
}

impl Placement {
    /// The group at `folder`, a path as [`folder_path`] reads it ("" for the root group).
    fn of(folder: Option<&str>) -> Result<Self, WriteError> {
        let path = folder.map(folder_path).transpose()?.unwrap_or_default();
        let spare = path.iter().map(|_| random_uuid()).collect::<Result<_, _>>()?;
        Ok(Self { path, spare })
    }

    /// The group of `groups`, a file's as [`Editor::groups`] lists them, that the path
    /// names, and the groups to add first for the parts it does not have yet. At each level
    /// the first group of that name is taken, as KeePassXC's command line takes it.
    ///
    /// # Errors
    /// [`EditError::Invalid`] for a path that leads into the recycle bin.
    fn resolve(&self, groups: &[GroupSummary]) -> Result<(Uuid, Vec<Change>), EditError> {
        let root = groups.iter().find(|group| group.parent.is_none()).ok_or_else(|| {
            EditError::NotFound("(root group): expected one | received: none".to_owned())
        })?;
        if let Some(reason) = &root.change_refusal {
            return Err(EditError::Invalid(reason.clone()));
        }
        let mut parent = root.uuid;
        let mut added = Vec::new();
        for (name, spare) in self.path.iter().zip(&self.spare) {
            let existing = added.is_empty().then(|| {
                groups.iter().find(|group| group.parent == Some(parent) && group.name == *name)
            });
            match existing.flatten() {
                Some(group) if group.in_recycle_bin => {
                    return Err(EditError::Invalid(in_bin_folder(&self.path.join("/"))));
                }
                Some(GroupSummary { change_refusal: Some(reason), .. }) => {
                    return Err(EditError::Invalid(reason.clone()));
                }
                Some(group) => parent = group.uuid,
                None => {
                    added.push(Change::AddGroup(NewGroup {
                        uuid: *spare,
                        parent: Some(parent),
                        name: name.clone(),
                        notes: String::new(),
                        icon: None,
                    }));
                    parent = *spare;
                }
            }
        }
        Ok((parent, added))
    }
}

impl Planned {
    /// The changes the write is on a file of `groups` (as [`Editor::groups`] lists them):
    /// the groups its folder needs, then the change, then, for an entry that changes folder,
    /// its move.
    fn changes_on(&self, groups: &[GroupSummary]) -> Result<Vec<Change>, EditError> {
        let Some(place) = &self.place else { return Ok(vec![self.change.clone()]) };
        let (group, mut changes) = place.resolve(groups)?;
        match &self.change {
            Change::Add(entry) => {
                changes.push(Change::Add(NewEntry { group: Some(group), ..entry.clone() }));
            }
            Change::Edit { uuid, edit } => {
                if !is_empty_edit(edit) {
                    changes.insert(0, self.change.clone());
                }
                changes.push(Change::MoveEntry { uuid: *uuid, group });
            }
            other => changes.push(other.clone()),
        }
        Ok(changes)
    }
}

/// The changes of every write of `planned` on a file of `groups`: a group one of them adds
/// is there for the ones after it, so two items of a new folder make one group.
fn changes_of(planned: &[Planned], groups: &[GroupSummary]) -> Result<Vec<Change>, EditError> {
    let mut groups = groups.to_vec();
    let mut changes = Vec::new();
    for write in planned {
        let made = write.changes_on(&groups)?;
        for change in &made {
            if let Change::AddGroup(group) = change {
                let mut path = groups
                    .iter()
                    .find(|known| Some(known.uuid) == group.parent)
                    .map_or_else(Vec::new, |parent| parent.path.clone());
                path.push(group.name.clone());
                groups.push(GroupSummary {
                    uuid: group.uuid,
                    name: group.name.clone(),
                    parent: group.parent,
                    path,
                    in_recycle_bin: false,
                    entries: 0,
                    change_refusal: None,
                });
            }
        }
        changes.extend(made);
    }
    Ok(changes)
}

/// The entry an imported item becomes, its earlier passwords as history items.
fn plan_import(item: &ImportedItem) -> Result<Planned, WriteError> {
    let (mut planned, _) = plan_create(in_group(item)?.create())?;
    if let Change::Add(entry) = &mut planned.change {
        entry.history = item
            .history
            .iter()
            .map(|past| EarlierVersion {
                password: NewField::new("Password", past.password.as_str()).protected(true),
                saved: past
                    .used
                    .as_deref()
                    .and_then(parse_rfc3339_utc)
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .and_then(|since| i64::try_from(since.as_secs()).ok()),
            })
            .collect();
    }
    Ok(planned)
}

/// The content of an imported item with the group path of its folder as its folder id.
fn in_group(item: &ImportedItem) -> Result<ItemContent, WriteError> {
    let mut content = item.content.clone();
    content.set_folder_id(
        item.folder.as_deref().map(folder_path).transpose()?.map(|path| path.join("/")),
    );
    Ok(content)
}

fn is_empty_edit(edit: &EntryEdit) -> bool {
    edit.set_fields.is_empty()
        && edit.remove_fields.is_empty()
        && edit.set_attachments.is_empty()
        && edit.remove_attachments.is_empty()
        && edit.tags.is_none()
        && edit.earlier_passwords.is_empty()
}

/// Applies `changes` in turn; changed when any of them changed something.
fn apply_all(
    editor: &mut Editor,
    changes: &[Change],
    context: &Context,
) -> Result<Applied, EditError> {
    let mut applied = Applied::Unchanged;
    for change in changes {
        if editor.apply(change, context)? == Applied::Changed {
            applied = Applied::Changed;
        }
    }
    Ok(applied)
}

/// [`apply_all`] over a file another program saved after `base`, as
/// [`Editor::apply_over`] replays one change. The caller drops `editor` on an error, so a
/// change half made is never saved.
fn apply_all_over(
    editor: &mut Editor,
    base: &Editor,
    changes: &[Change],
    context: &Context,
) -> Result<Applied, EditError> {
    let mut applied = Applied::Unchanged;
    for change in changes {
        if editor.apply_over(base, change, context)? == Applied::Changed {
            applied = Applied::Changed;
        }
    }
    Ok(applied)
}

/// The group path a folder names: its parts between the slashes, with one slash at either
/// end ignored. A KeePass group name may hold a `/`, but such a group cannot be named here,
/// as KeePassXC's command line cannot name it either.
///
/// # Errors
/// [`WriteError::Refused`] for a path with an empty part, or none at all.
pub(super) fn folder_path(folder: &str) -> Result<Vec<String>, WriteError> {
    let trimmed = folder.strip_prefix('/').unwrap_or(folder);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if trimmed.is_empty() {
        return Err(WriteError::Refused(format!(
            "(folder {folder:?}): expected a group path such as Work/Servers | received: the \
             root group; give no folder to put the item there"
        )));
    }
    let path: Vec<String> = trimmed.split('/').map(str::to_owned).collect();
    if path.iter().any(String::is_empty) {
        return Err(WriteError::Refused(format!(
            "(folder {folder:?}): expected a group name between each two slashes | received: \
             an empty one"
        )));
    }
    Ok(path)
}

fn in_bin_folder(folder: &str) -> String {
    format!(
        "(folder {folder:?}): expected a group outside the recycle bin | received: the bin or a \
         group in it; `vault rm` moves an item there"
    )
}

/// The change `write`, a create, makes, and the id of the entry it adds. A create reads
/// nothing of the database, so a new one is filled with these too.
fn plan_create(write: VaultWrite<'_>) -> Result<(Planned, String), WriteError> {
    let created = |entry: NewEntry, folder: Option<&str>| -> Result<_, WriteError> {
        let id = id_of_uuid(entry.uuid);
        let place = folder.map(|folder| Placement::of(Some(folder))).transpose()?;
        Ok((Planned { change: Change::Add(entry), place }, id))
    };
    match write {
        VaultWrite::CreateLogin(item) => {
            created(new_login(random_uuid()?, item)?, item.folder_id.as_deref())
        }
        VaultWrite::CreateNote(item) => {
            created(new_note(random_uuid()?, item)?, item.folder_id.as_deref())
        }
        VaultWrite::CreateSshKey(item) => {
            created(new_ssh_key(random_uuid()?, item)?, item.folder_id.as_deref())
        }
        VaultWrite::CreateCard(item) => {
            created(new_card(random_uuid()?, item)?, item.folder_id.as_deref())
        }
        VaultWrite::CreateIdentity(item) => {
            created(new_identity(random_uuid()?, item)?, item.folder_id.as_deref())
        }
        _ => Err(refused("the write", "a create", "another write")),
    }
}

/// Adds `items` to `editor`, a database being made, each in the group its folder names.
pub(super) fn add_items(editor: &mut Editor, items: &[ImportedItem]) -> Result<(), String> {
    let planned = items
        .iter()
        .map(plan_import)
        .collect::<Result<Vec<_>, WriteError>>()
        .map_err(|error| error.to_string())?;
    let context = Context {
        now: unix_seconds(),
        spare_uuid: random_uuid().map_err(|error| error.to_string())?,
    };
    let changes = changes_of(&planned, &editor.groups()).map_err(|error| error.to_string())?;
    apply_all(editor, &changes, &context).map_err(|error| error.to_string())?;
    Ok(())
}

/// The change a write is, and the id of the item it is about.
fn plan(entries: &ReadEntries, write: VaultWrite<'_>) -> Result<(Planned, String), WriteError> {
    // The change an edit is, with a move when the item changes folder.
    let edited = |id: &str, edit: EntryEdit, old: Option<&str>, new: Option<&str>| {
        let place = (old != new).then(|| Placement::of(new)).transpose()?;
        let change = Change::Edit { uuid: uuid_of_id(id)?, edit };
        Ok::<_, WriteError>((Planned { change, place }, id.to_owned()))
    };
    let only = |change: Change, id: &str| (Planned { change, place: None }, id.to_owned());
    Ok(match write {
        VaultWrite::UpdateLogin { id, item }
        | VaultWrite::UpdateLoginWithEarlierPassword { id, item, .. } => {
            let (item_type, entry) = editable(entries, id)?;
            let entry = &entry;
            expect_type(id, item_type, ItemType::Login)?;
            let old = login_of(entry);
            let mut edit = login_edit(entry, &old, item)?;
            // A password the entry never held: one history item of its own.
            if let VaultWrite::UpdateLoginWithEarlierPassword { earlier_password, .. } = write
                && !earlier_password.is_empty()
            {
                edit.earlier_passwords = vec![NewField::new("Password", earlier_password)];
            }
            edited(id, edit, old.folder_id.as_deref(), item.folder_id.as_deref())?
        }
        VaultWrite::UpdateNote { id, item } => {
            let (item_type, entry) = editable(entries, id)?;
            let entry = &entry;
            expect_type(id, item_type, ItemType::SecureNote)?;
            let old = note_of(entry);
            let edit = note_edit(&old, item)?;
            edited(id, edit, old.folder_id.as_deref(), item.folder_id.as_deref())?
        }
        VaultWrite::UpdateCard { id, item } => {
            let (item_type, entry) = editable(entries, id)?;
            let entry = &entry;
            expect_type(id, item_type, ItemType::Card)?;
            let old = card_of(entry);
            let edit = card_edit(&old, item)?;
            edited(id, edit, old.folder_id.as_deref(), item.folder_id.as_deref())?
        }
        VaultWrite::UpdateIdentity { id, item } => {
            let (item_type, entry) = editable(entries, id)?;
            let entry = &entry;
            expect_type(id, item_type, ItemType::Identity)?;
            let old = identity_of(entry);
            let edit = identity_edit(&old, item)?;
            edited(id, edit, old.folder_id.as_deref(), item.folder_id.as_deref())?
        }
        // The title, the notes and the custom strings (the `chaveiro.*` policy among them),
        // as for a note: the edit names strings only, so the key attachment, the
        // `KeeAgent.settings` attachment and the password that may be the key's passphrase
        // are left exactly as they are.
        VaultWrite::UpdateSshKey { id, item } => {
            let (item_type, entry) = editable(entries, id)?;
            let entry = &entry;
            expect_type(id, item_type, ItemType::SshKey)?;
            let old = note_of(entry);
            let edit = note_edit(&old, item)?;
            edited(id, edit, old.folder_id.as_deref(), item.folder_id.as_deref())?
        }
        VaultWrite::Trash { id } => only(Change::Remove { uuid: uuid_of_id(id)? }, id),
        VaultWrite::Restore { id } => only(Change::Restore { uuid: uuid_of_id(id)? }, id),
        VaultWrite::CreateLogin(_)
        | VaultWrite::CreateNote(_)
        | VaultWrite::CreateSshKey(_)
        | VaultWrite::CreateCard(_)
        | VaultWrite::CreateIdentity(_) => return plan_create(write),
        // `vault trash delete` refuses a database before it gets here.
        VaultWrite::Delete { .. } => {
            return Err(refused("the permanent delete", "a server account", "a KeePass database"));
        }
        VaultWrite::CreateShared { .. } => {
            return Err(refused(
                "an organization's new item",
                "a server account",
                "a KeePass database",
            ));
        }
        // Planned item by item, by `start_import`.
        VaultWrite::Import { .. } => {
            return Err(refused("the import", "one write", "an import of many items"));
        }
    })
}

/// The group the one at `index` is in. By place, since two groups can have one identifier:
/// `groups` has each group right after its parent and the subtrees of the siblings before it.
fn parent_index(groups: &[GroupSummary], index: usize) -> Option<usize> {
    let depth = groups.get(index)?.path.len().checked_sub(1)?;
    groups.get(..index)?.iter().rposition(|group| group.path.len() == depth)
}

/// Whether the group at `index` is the recycle bin: in it, and not in a group that is.
fn is_recycle_bin(groups: &[GroupSummary], index: usize) -> bool {
    let in_bin = |index: usize| groups.get(index).is_some_and(|group| group.in_recycle_bin);
    in_bin(index) && !parent_index(groups, index).is_some_and(in_bin)
}

/// The folders a file's `groups` make: every group but the root and the recycle bin, those
/// outside the bin first. The path of a folder in the bin starts below the bin, which is
/// not named in it. Groups without an identifier of their own get ids no write finds a group
/// by, so that what each holds is counted under it alone.
fn folder_listings(groups: &[GroupSummary]) -> Vec<FolderListing> {
    // The root group and the bin are not folders.
    let is_folder = |index: usize| index > 0 && !is_recycle_bin(groups, index);
    let bin_depth = (0..groups.len())
        .find(|index| is_recycle_bin(groups, *index))
        .and_then(|index| groups.get(index))
        .map_or(0, |bin| bin.path.len());
    let id_of = |index: usize| {
        groups.get(index).map(|group| match group.change_refusal {
            Some(_) => format!("{}-{index}", id_of_uuid(group.uuid)),
            None => id_of_uuid(group.uuid),
        })
    };
    let listing = |(index, group): (usize, &GroupSummary)| FolderListing {
        id: id_of(index).unwrap_or_default(),
        parent: parent_index(groups, index).filter(|parent| is_folder(*parent)).and_then(id_of),
        name: group.name.clone(),
        path: if group.in_recycle_bin {
            group.path.iter().skip(bin_depth).cloned().collect()
        } else {
            group.path.clone()
        },
        items: group.entries,
        trashed: group.in_recycle_bin,
        change_refusal: group.change_refusal.clone(),
    };
    let folders = || groups.iter().enumerate().filter(|(index, _)| is_folder(*index));
    let outside = folders().filter(|(_, group)| !group.in_recycle_bin).map(listing);
    let inside = folders().filter(|(_, group)| group.in_recycle_bin).map(listing);
    outside.chain(inside).collect()
}

/// The words a cipher is named by in a request and an answer.
const fn cipher_name(cipher: Cipher) -> &'static str {
    match cipher {
        Cipher::Aes256Cbc => "aes256",
        Cipher::ChaCha20 => "chacha20",
        Cipher::Twofish256Cbc => "twofish",
        // A cipher a newer editor knows and this build does not name.
        _ => "unknown",
    }
}

/// The words a compression is named by in a request and an answer.
const fn compression_name(compression: Compression) -> &'static str {
    match compression {
        Compression::None => "none",
        Compression::Gzip => "gzip",
        _ => "unknown",
    }
}

/// The settings `editor` holds, in the vault's terms.
fn settings_of(editor: &Editor) -> Result<DatabaseSettings, WriteError> {
    let settings = editor
        .settings()
        .map_err(|error| WriteError::Unavailable(format!("(database settings): {error}")))?;
    let kdf = cost_of(settings.kdf).map_err(WriteError::Unavailable)?;
    let bin_folder = settings.recycle_bin_group.and_then(|uuid| {
        editor
            .groups()
            .into_iter()
            .find(|group| group.uuid == uuid)
            .map(|group| BinFolder { id: id_of_uuid(group.uuid), path: group.path.join("/") })
    });
    Ok(DatabaseSettings {
        format: format!("KDBX {}", settings.version),
        name: settings.name,
        description: settings.description,
        cipher: cipher_name(settings.cipher).to_owned(),
        compression: compression_name(settings.compression).to_owned(),
        kdf,
        recycle_bin: settings.recycle_bin,
        recycle_bin_group: bin_folder,
        history_max_items: settings.history_max_items,
        history_max_size: settings.history_max_size,
    })
}

/// The editor's settings change for `write`, refusing a cipher, compression or key
/// derivation the editor cannot write.
fn settings_edit_of(write: SettingsWrite<'_>) -> Result<SettingsEdit, WriteError> {
    let cipher = write
        .cipher
        .map(|name| match name {
            "aes256" => Ok(Cipher::Aes256Cbc),
            "chacha20" => Ok(Cipher::ChaCha20),
            "twofish" => Ok(Cipher::Twofish256Cbc),
            other => Err(WriteError::Refused(format!(
                "(cipher): expected aes256, chacha20 or twofish | received: {other:?}"
            ))),
        })
        .transpose()?;
    let compression = write
        .compression
        .map(|name| match name {
            "gzip" => Ok(Compression::Gzip),
            "none" => Ok(Compression::None),
            other => Err(WriteError::Refused(format!(
                "(compression): expected gzip or none | received: {other:?}"
            ))),
        })
        .transpose()?;
    let kdf = write.kdf.map(kdf_of_cost).transpose()?;
    // The folder was looked up by the caller. The editor refuses one the file no longer
    // has, the root, or one inside the bin it replaces, when the change is applied.
    let recycle_bin_group = write.recycle_bin_group.map(uuid_of_id).transpose()?;
    Ok(SettingsEdit {
        name: write.name.map(str::to_owned),
        description: write.description.map(str::to_owned),
        cipher,
        compression,
        kdf,
        recycle_bin: write.recycle_bin,
        recycle_bin_group,
        history_max_items: write.history_max_items,
        history_max_size: write.history_max_size,
    })
}

/// The key derivation a database is saved with for `cost`: Argon2 at version 0x13, as
/// KeePassXC writes it.
fn kdf_of_cost(cost: KdfCost) -> Result<Kdf, WriteError> {
    match cost {
        KdfCost::AesKdf { rounds } => Ok(Kdf::AesKdf { rounds }),
        KdfCost::Argon2 { variant, iterations, memory_kib, parallelism } => Ok(Kdf::Argon2 {
            variant: match variant {
                chaveiro_core::kdf::Argon2Variant::D => Argon2Variant::D,
                chaveiro_core::kdf::Argon2Variant::Id => Argon2Variant::Id,
            },
            version: 0x13,
            memory_bytes: memory_kib.saturating_mul(1024),
            iterations,
            parallelism: u32::try_from(parallelism).map_err(|_| {
                WriteError::Refused(format!(
                    "(key derivation): expected parallelism a lane count below 2^32 | \
                     received: {parallelism}"
                ))
            })?,
        }),
        KdfCost::Pbkdf2 { .. } => Err(WriteError::Refused(
            "(key derivation): expected Argon2 or AES-KDF | received: PBKDF2, which a KeePass \
             database does not use"
                .to_owned(),
        )),
    }
}

/// The change a folder write is, worked out against a file's `groups`.
///
/// # Errors
/// [`WriteError::ItemMissing`] for a folder the file does not have, and
/// [`WriteError::Refused`] for an id that is none.
fn plan_folder(
    groups: &[GroupSummary],
    write: FolderWrite<'_>,
    new: Uuid,
) -> Result<Planned, WriteError> {
    let known = |id: &str| -> Result<Uuid, WriteError> {
        let uuid = uuid_of_id(id)?;
        match groups.iter().find(|group| group.uuid == uuid) {
            Some(GroupSummary { change_refusal: Some(reason), .. }) => {
                Err(WriteError::Refused(reason.clone()))
            }
            Some(_) => Ok(uuid),
            None => Err(WriteError::ItemMissing(format!(
                "(folder {id}): expected a folder of the database | received: none; `chaveiro \
                 vault folder list` shows them"
            ))),
        }
    };
    let change = match write {
        FolderWrite::Create { name, parent } => Change::AddGroup(NewGroup {
            uuid: new,
            parent: parent.map(known).transpose()?,
            name: name.to_owned(),
            notes: String::new(),
            icon: None,
        }),
        FolderWrite::Rename { id, name } => Change::EditGroup {
            uuid: known(id)?,
            edit: GroupEdit { name: Some(name.to_owned()), ..GroupEdit::default() },
        },
        FolderWrite::Move { id, parent } => Change::MoveGroup {
            uuid: known(id)?,
            // The top level is the root group.
            parent: match parent {
                Some(parent) => known(parent)?,
                None => groups
                    .iter()
                    .find(|group| group.parent.is_none())
                    .map(|root| root.uuid)
                    .ok_or_else(|| {
                        WriteError::Unavailable(
                            "(root group): expected one | received: none".to_owned(),
                        )
                    })?,
            },
        },
        FolderWrite::Remove { id } => Change::RemoveGroup { uuid: known(id)? },
        FolderWrite::Restore { id } => Change::RestoreGroup { uuid: known(id)? },
    };
    Ok(Planned { change, place: None })
}

/// Entry `id`, its strings opened for this write, and the type it lists as, when it may be
/// changed: it is in the database and outside the recycle bin.
fn editable(
    entries: &ReadEntries,
    id: &str,
) -> Result<(ItemType, chaveiro_kdbx::Entry), WriteError> {
    let (item_type, entry) = entries.typed_entry(id).map_err(|error| {
        // The daemon adds what to run next to an item that is missing; one whose values do
        // not open (the vault locked meanwhile) is not missing.
        if entries.index(id).is_err() {
            WriteError::ItemMissing(error.to_string())
        } else {
            WriteError::Unavailable(error.to_string())
        }
    })?;
    if entry.in_recycle_bin {
        return Err(WriteError::Refused(
            "(vault write): expected an item outside the recycle bin | received: an item in it; \
             restore it first"
                .to_owned(),
        ));
    }
    Ok((item_type, entry))
}

fn expect_type(id: &str, found: ItemType, wanted: ItemType) -> Result<(), WriteError> {
    if found == wanted {
        return Ok(());
    }
    Err(WriteError::Refused(format!(
        "(vault item {id}): expected {wanted:?} content | received: the entry is a {found:?}"
    )))
}

/// The part of an entry that [`Difference`] names, as the protocol words it.
fn history_field_of(difference: Difference) -> VaultHistoryField {
    match difference {
        Difference::String(key) => match key.as_str() {
            "Title" => VaultHistoryField::Title,
            "UserName" => VaultHistoryField::UserName,
            "Password" => VaultHistoryField::Password,
            "URL" => VaultHistoryField::Url,
            "Notes" => VaultHistoryField::Notes,
            _ => VaultHistoryField::Custom { name: key },
        },
        Difference::Attachment(name) => VaultHistoryField::Attachment { name },
        Difference::Tags => VaultHistoryField::Tags,
        Difference::Other => VaultHistoryField::Other,
    }
}

fn edit_failure(error: EditError) -> WriteError {
    match error {
        EditError::NotFound(reason) => WriteError::ItemMissing(reason),
        EditError::Conflict(reason) => WriteError::Conflict(reason),
        EditError::Invalid(reason) => WriteError::Refused(reason),
    }
}

pub(super) fn unix_seconds() -> i64 {
    i64::try_from(unix_now()).unwrap_or(i64::MAX)
}

/// Fills `buffer` from the system's random source.
pub(super) fn fill_random(buffer: &mut [u8]) -> io::Result<()> {
    getrandom::fill(buffer).map_err(|error| io::Error::other(error.to_string()))
}

pub(super) fn random_uuid() -> Result<Uuid, WriteError> {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes).map_err(|error| {
        WriteError::Unavailable(format!(
            "(random identifier): expected the system's random source to answer | received: \
             {error}; nothing was written"
        ))
    })?;
    Ok(Uuid::from_bytes(bytes))
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    #[test]
    fn a_settings_write_names_the_cipher_compression_and_key_derivation_the_editor_takes() {
        let edit = settings_edit_of(SettingsWrite {
            cipher: Some("twofish"),
            compression: Some("none"),
            kdf: Some(KdfCost::Argon2 {
                variant: chaveiro_core::kdf::Argon2Variant::D,
                iterations: 3,
                memory_kib: 2048,
                parallelism: 2,
            }),
            recycle_bin: Some(false),
            ..SettingsWrite::default()
        })
        .unwrap();

        assert_eq!(
            (edit.cipher, edit.compression, edit.kdf, edit.recycle_bin),
            (
                Some(Cipher::Twofish256Cbc),
                Some(Compression::None),
                Some(Kdf::Argon2 {
                    variant: Argon2Variant::D,
                    version: 0x13,
                    memory_bytes: 2 * 1024 * 1024,
                    iterations: 3,
                    parallelism: 2,
                }),
                Some(false)
            )
        );
    }

    #[test]
    fn a_name_the_editor_does_not_take_is_refused_with_the_value() {
        for (write, expected) in [
            (
                SettingsWrite { cipher: Some("rc4"), ..SettingsWrite::default() },
                "(cipher): expected aes256, chacha20 or twofish | received: \"rc4\"",
            ),
            (
                SettingsWrite { compression: Some("zip"), ..SettingsWrite::default() },
                "(compression): expected gzip or none | received: \"zip\"",
            ),
            (
                SettingsWrite {
                    kdf: Some(KdfCost::Pbkdf2 { iterations: 1 }),
                    ..SettingsWrite::default()
                },
                "(key derivation): expected Argon2 or AES-KDF | received: PBKDF2",
            ),
        ] {
            let refused = settings_edit_of(write).unwrap_err();
            assert!(
                matches!(&refused, WriteError::Refused(text) if text.contains(expected)),
                "expected {expected:?} | received: {refused:?}"
            );
        }
    }

    #[test]
    fn a_bin_group_goes_to_the_editor_as_the_uuid_its_id_names_and_a_bad_id_is_refused() {
        let id = id_of_uuid(Uuid::from_bytes([7; 16]));

        let edit = settings_edit_of(SettingsWrite {
            recycle_bin_group: Some(&id),
            ..SettingsWrite::default()
        })
        .unwrap();

        assert_eq!(edit.recycle_bin_group, Some(Uuid::from_bytes([7; 16])));
        let refused = settings_edit_of(SettingsWrite {
            recycle_bin_group: Some("not-an-id"),
            ..SettingsWrite::default()
        })
        .unwrap_err();
        assert!(
            matches!(&refused, WriteError::ItemMissing(text) if text.contains("not-an-id")),
            "(bin group id): expected the id named | received: {refused:?}"
        );
    }

    #[test]
    fn every_cipher_and_compression_has_the_name_a_request_gives_it() {
        assert_eq!(
            [Cipher::Aes256Cbc, Cipher::ChaCha20, Cipher::Twofish256Cbc].map(cipher_name),
            ["aes256", "chacha20", "twofish"]
        );
        assert_eq!([Compression::None, Compression::Gzip].map(compression_name), ["none", "gzip"]);
    }
}
