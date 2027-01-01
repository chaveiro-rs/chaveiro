// SPDX-License-Identifier: GPL-3.0-or-later

//! Changing a KDBX 3.1 or 4 database and keeping everything in it that was not changed.
//!
//! An [`Editor`] holds the document as a tree ([`crate::tree`]) beside the header settings
//! and the attachment pool. A save writes the version it read: a KDBX 3.1 file stays KDBX
//! 3.1, and content only KDBX 4 can hold is refused for it rather than upgraded behind the
//! caller's back (see [`Editor::needs_kdbx4`]). A [`Change`] edits that tree the way
//! KeePassXC does:
//!
//! - an edit pushes the old state of the entry to its history, honouring the database's
//!   `HistoryMaxItems` and `HistoryMaxSize`, and sets the modification and access times;
//! - removing an entry moves it to the recycle bin when the database has one enabled
//!   (creating the group when it names none), and otherwise deletes it and records a
//!   deleted object, so that a client that merges does not bring it back;
//! - restoring moves an entry from the recycle bin to the group it came from when the file
//!   records one (KDBX 4.1 `PreviousParentGroup`), and to the root group otherwise;
//! - groups are added, renamed, moved, removed and restored the same way, a group taking
//!   everything in it along; a group deleted for good, or emptied out of the bin, leaves a
//!   deleted object for itself and for every group and entry it held;
//! - a move sets the `LocationChanged` time of what moved, and nothing moves into the
//!   recycle bin except by a removal;
//! - restoring a history item pushes the current state to the history first, then gives the
//!   entry the item's fields, attachments and settings under its own identifier and times.
//!
//! Nothing here reads the clock or a random source: the caller passes the time and a spare
//! identifier in a [`Context`], and the random bytes for a save's seeds through the
//! `fill_random` of [`Editor::save`].
//!
//! # A file that changed meanwhile
//!
//! [`Editor::apply_over`] applies a change to a database another client saved after the one
//! the change was made on, which is the three-way case of a shared file. The change is
//! replayed on the newer database, so everything the other client did to other entries
//! stays. It is refused, and nothing is applied, when it would overwrite what the other
//! client did to the same entry: another client's edit of a field this change sets or
//! removes, the entry gone or deleted, or edited when this change removes it. That is
//! narrower than KeePassXC's rule (the newest modification time wins as a whole) because a
//! refusal costs the user a retry, and a silent overwrite costs a password.
//!
//! The same rule covers the other changes. Each is refused when:
//!
//! - a move of an entry or a group: the other client deleted it, moved it to the recycle
//!   bin, or moved it elsewhere; or deleted or binned the group it goes to; or (for a group)
//!   moved that group under the one being moved, which would make a cycle;
//! - a group edit: the other client changed the name, notes or icon this edit sets, to
//!   something else;
//! - a group removal: the other client deleted or binned the group, or, when the removal
//!   deletes for good, changed anything in it;
//! - any removal: the other client turned the recycle bin on or off, which decides whether
//!   the removal moves to the bin or deletes for good;
//! - a restore of a group: the other client deleted or restored it;
//! - emptying the bin: the bin holds an entry or group the other client put there, or an
//!   entry it changed there, since the user last saw it;
//! - restoring a history item: the other client changed the entry, or its history so that
//!   the index names a different item; removing a history item: the same for that item;
//! - adding a group: the other client deleted or binned its parent;
//! - a settings change: the other client changed a setting this change sets, to something
//!   else; for the recycle bin's group, also one that deleted the group the change names,
//!   or put it in the bin.
//!
//! # New databases and their keys
//!
//! [`Editor::create`] makes an empty KDBX 4.0 database the way KeePassXC 2.7 does.
//! [`Editor::set_kdf`], [`Editor::set_cipher`] and [`Editor::set_compression`] change what
//! the next save writes, and [`Editor::save_with_new_key`] replaces the master key.

use std::collections::{BTreeSet, HashMap, HashSet};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::{InnerStream, InnerStreamKind};
use crate::database::{Decrypted, check_header_hash, decrypt_file};
use crate::document::decode_base64;
use crate::error::KdbxError;
use crate::header::{Cipher, Compression, Header, Version};
use crate::kdf::{KdfParameters, aes_kdf_dictionary};
use crate::key::TransformedKey;
use crate::limits::ParseLimits;
use crate::model::{SecretBytes, Uuid};
use crate::time::TimeSpelling;
use crate::tree::{BinaryPool, Element, Node, PoolBinary, parse_tree};
use crate::variant::VariantDictionary;

mod groups;
mod settings;

pub use settings::{DatabaseSettings, NewDatabase, SettingsEdit};

/// The first version that records where an entry or group was before it went to the
/// recycle bin (`PreviousParentGroup`).
const PREVIOUS_PARENT_VERSION: Version = Version { major: 4, minor: 1 };

/// KeePass's defaults for the history of an entry.
const DEFAULT_HISTORY_MAX_ITEMS: i64 = 10;
const DEFAULT_HISTORY_MAX_SIZE: i64 = 6 * 1024 * 1024;

/// KeePass's standard folder icon.
const FOLDER_ICON: u32 = 48;
/// The standard icon KeePass gives the recycle bin.
const RECYCLE_BIN_ICON: u32 = 43;

/// What a change needs from outside the crate: the time, and an identifier no group or
/// entry has, for the recycle bin a trash may have to create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Context {
    /// Seconds since the Unix epoch.
    pub now: i64,
    /// A random identifier for a group this change may create.
    pub spare_uuid: Uuid,
}

/// A string of an entry to set.
#[derive(Clone)]
pub struct NewField {
    /// The string's name: `Title`, `UserName`, `Password`, `URL`, `Notes` or a custom one.
    pub key: String,
    /// The value. Wiped when dropped.
    pub value: Zeroizing<String>,
    /// Whether the file protects the value. `None` keeps what an existing string has, and
    /// gives a new one the database's setting for that standard string, or none for a
    /// custom one.
    pub protected: Option<bool>,
}

impl NewField {
    /// A string that keeps (or takes the default of) its protection.
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self { key: key.into(), value: Zeroizing::new(value.into()), protected: None }
    }

    /// The same string, protected or not.
    #[must_use]
    pub fn protected(mut self, protected: bool) -> Self {
        self.protected = Some(protected);
        self
    }
}

impl std::fmt::Debug for NewField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewField")
            .field("key", &self.key)
            .field("protected", &self.protected)
            .finish_non_exhaustive()
    }
}

/// A file to attach to an entry.
#[derive(Clone)]
pub struct NewAttachment {
    /// The name the entry lists it under.
    pub name: String,
    /// The content. Wiped when dropped.
    pub data: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for NewAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAttachment")
            .field("name", &self.name)
            .field("bytes", &self.data.len())
            .finish()
    }
}

/// An entry to add.
#[derive(Debug, Clone)]
pub struct NewEntry {
    /// The entry's identifier, drawn by the caller.
    pub uuid: Uuid,
    /// The group to add it to; `None` for the root group.
    pub group: Option<Uuid>,
    /// Its strings, in order. Missing standard ones are not added.
    pub fields: Vec<NewField>,
    /// Its tags.
    pub tags: Vec<String>,
    /// Its attachments.
    pub attachments: Vec<NewAttachment>,
    /// Earlier passwords, oldest first, each a history item that is the new entry with
    /// that password: what an entry brought from another vault remembers.
    pub history: Vec<EarlierVersion>,
}

/// A history item of a [`NewEntry`].
#[derive(Debug, Clone)]
pub struct EarlierVersion {
    /// The password it held, a [`NewField`] of key `Password`.
    pub password: NewField,
    /// When it was saved, in Unix seconds; `None` for now.
    pub saved: Option<i64>,
}

/// What an edit sets and removes, by name. Everything else the entry holds stays as it is.
#[derive(Debug, Clone, Default)]
pub struct EntryEdit {
    /// Strings to set: replaced in place when the entry has one of that name, added after
    /// the others when not.
    pub set_fields: Vec<NewField>,
    /// Names of strings to remove.
    pub remove_fields: Vec<String>,
    /// Attachments to set, by name.
    pub set_attachments: Vec<NewAttachment>,
    /// Names of attachments to remove.
    pub remove_attachments: Vec<String>,
    /// The tags to hold, when they change.
    pub tags: Option<Vec<String>>,
    /// Passwords to put in the entry's history without ever having been its password, each as
    /// a history item that is the entry as it was before the edit with that `Password`. The
    /// values are those of [`NewField`]s of key `Password`. They go in before the entry's own
    /// state, so the newest item is still the entry as it was. A merge of another entry into
    /// this one records the password it did not keep this way.
    pub earlier_passwords: Vec<NewField>,
}

/// A change to a database.
#[derive(Debug, Clone)]
pub enum Change {
    /// Adds an entry.
    Add(NewEntry),
    /// Changes entry `uuid`.
    Edit {
        /// The entry.
        uuid: Uuid,
        /// What to set and remove.
        edit: EntryEdit,
    },
    /// Moves entry `uuid` to the recycle bin, or deletes it when the database has none.
    Remove {
        /// The entry.
        uuid: Uuid,
    },
    /// Moves entry `uuid` out of the recycle bin.
    Restore {
        /// The entry.
        uuid: Uuid,
    },
    /// Moves entry `uuid` to another group outside the recycle bin.
    MoveEntry {
        /// The entry.
        uuid: Uuid,
        /// The group it goes to.
        group: Uuid,
    },
    /// Makes history item `index` of entry `uuid` (0 is the oldest, as
    /// [`Editor::history_of`] lists them) the entry's current state. The current state goes
    /// to the history first, as KeePassXC does it.
    RestoreHistory {
        /// The entry.
        uuid: Uuid,
        /// The history item.
        index: usize,
    },
    /// Removes history items of entry `uuid`: item `index`, or every item for `None`.
    RemoveHistory {
        /// The entry.
        uuid: Uuid,
        /// The history item, or `None` for all of them.
        index: Option<usize>,
    },
    /// Adds a group.
    AddGroup(NewGroup),
    /// Renames group `uuid`, or changes its notes or icon.
    EditGroup {
        /// The group.
        uuid: Uuid,
        /// What to set.
        edit: GroupEdit,
    },
    /// Moves group `uuid`, with everything in it, under another group outside the recycle
    /// bin.
    MoveGroup {
        /// The group.
        uuid: Uuid,
        /// Its new parent.
        parent: Uuid,
    },
    /// Moves group `uuid` to the recycle bin, or deletes it and everything in it when the
    /// database has none, recording a deleted object for each. A group that holds the
    /// recycle bin is refused while the bin is on.
    RemoveGroup {
        /// The group.
        uuid: Uuid,
    },
    /// Moves group `uuid` out of the recycle bin.
    RestoreGroup {
        /// The group.
        uuid: Uuid,
    },
    /// Deletes everything in the recycle bin for good, recording a deleted object for each
    /// entry and group. The bin group itself stays.
    EmptyRecycleBin,
    /// Changes the database's name, description, recycle bin setting or history limits.
    EditSettings(SettingsEdit),
}

/// A group to add.
#[derive(Debug, Clone)]
pub struct NewGroup {
    /// The group's identifier, drawn by the caller.
    pub uuid: Uuid,
    /// The group to add it to; `None` for the root group.
    pub parent: Option<Uuid>,
    /// Its name.
    pub name: String,
    /// Its notes.
    pub notes: String,
    /// Its icon, an index into KeePass's standard icons; `None` for the folder icon.
    pub icon: Option<u32>,
}

/// What a group edit sets. `None` keeps what the group has.
#[derive(Debug, Clone, Default)]
pub struct GroupEdit {
    /// A new name.
    pub name: Option<String>,
    /// New notes.
    pub notes: Option<String>,
    /// A new standard icon.
    pub icon: Option<u32>,
}

/// A group of the database, as [`Editor::groups`] lists them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSummary {
    /// The group identifier.
    pub uuid: Uuid,
    /// The group name.
    pub name: String,
    /// The parent group; `None` for the root group.
    pub parent: Option<Uuid>,
    /// Names of the groups from just below the root down to this one; empty for the root.
    pub path: Vec<String>,
    /// Whether this is the recycle bin or lies under it.
    pub in_recycle_bin: bool,
    /// How many entries are directly in this group, those of its subgroups not counted.
    pub entries: usize,
    /// Why the group is not changed and receives nothing: it has no identifier, or not one
    /// of its own, so a change that names it could land on another.
    pub change_refusal: Option<String>,
}

/// Something a history item has that its entry does not, by name: never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Difference {
    /// A string of this key, one the other has not or whose text or protection differs.
    String(String),
    /// An attachment of this name, one the other has not or whose bytes differ.
    Attachment(String),
    /// The tags.
    Tags,
    /// Something else a restore would bring back: the icon, the colours, the auto-type.
    Other,
}

/// One history item of an entry, as [`Editor::history_differences`] lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryDifferences {
    /// When the item was last modified, in Unix seconds, when the file says.
    pub modified: Option<i64>,
    /// What differs between the item and the entry as it is now; empty when restoring the
    /// item would change nothing.
    pub differs: Vec<Difference>,
}

/// What a change did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    /// The document changed; it is to be saved.
    Changed,
    /// The change set what already was: nothing changed and nothing is to be saved.
    Unchanged,
}

/// Why a change was not applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// The entry or group the change names is not in the database.
    NotFound(String),
    /// Another client changed what this change would overwrite.
    Conflict(String),
    /// The change itself cannot be made: an entry that already exists, a trash of what is in
    /// the bin.
    Invalid(String),
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::NotFound(reason) | Self::Conflict(reason) | Self::Invalid(reason)) = self;
        f.write_str(reason)
    }
}

impl std::error::Error for EditError {}

/// A KDBX 3.1 or 4 database that can be changed and saved.
///
/// Holds the whole document, secrets decrypted, until it is dropped, and wipes them then.
/// `Debug` prints sizes only.
#[derive(Clone)]
pub struct Editor {
    pub(crate) version: Version,
    pub(crate) cipher: Cipher,
    pub(crate) compression: Compression,
    /// The KDF parameters as a KDBX 4 dictionary. A KDBX 3 file's transform seed and rounds
    /// are held as the AES-KDF dictionary they amount to.
    pub(crate) kdf_dictionary: VariantDictionary,
    pub(crate) extra_header_fields: Vec<(u8, Vec<u8>)>,
    pub(crate) inner_stream: InnerStreamKind,
    /// Every attachment, whichever way the file stored it; entries refer to them by index.
    pub(crate) pool: Vec<PoolBinary>,
    /// The `KeePassFile` element.
    pub(crate) root: Element,
    /// What [`Editor::kdbx4_only_content`] found when the file was read: a KDBX 3 file
    /// that already held it is written back as it was.
    kdbx4_content_at_open: BTreeSet<&'static str>,
}

impl std::fmt::Debug for Editor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Editor")
            .field("version", &self.version)
            .field("attachments", &self.pool.len())
            .finish_non_exhaustive()
    }
}

/// The content of an entry that a change can touch, for comparing two copies of it.
#[derive(PartialEq, Eq)]
struct EntryContent {
    /// Key, value and protection of each string.
    strings: Vec<(String, Zeroizing<String>, bool)>,
    /// Name and SHA-256 of each attachment.
    attachments: Vec<(String, [u8; 32])>,
    tags: String,
}

impl EntryContent {
    fn string(&self, key: &str) -> Option<(&str, bool)> {
        self.strings
            .iter()
            .find(|(name, _, _)| name == key)
            .map(|(_, value, protected)| (value.as_str(), *protected))
    }

    fn attachment(&self, name: &str) -> Option<&[u8; 32]> {
        self.attachments.iter().find(|(held, _)| held == name).map(|(_, digest)| digest)
    }
}

/// The KDF settings a save of a file under `header` writes back: its own dictionary, or the
/// AES-KDF fields of a KDBX 3 header as one.
pub(crate) fn kdf_dictionary_of(header: &Header) -> Result<VariantDictionary, KdbxError> {
    match (&header.kdf_dictionary, header.kdf_parameters()) {
        (Some(dictionary), _) => Ok(dictionary.clone()),
        (None, KdfParameters::Aes { seed, rounds }) => Ok(aes_kdf_dictionary(seed, *rounds)),
        // A KDBX 3 header has only the AES-KDF fields.
        (None, KdfParameters::Argon2 { .. }) => {
            Err(KdbxError::corrupt("header", "AES-KDF fields", "Argon2"))
        }
    }
}

/// Settings of an entry the agent's items do not carry: [`Editor::settings_of`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EntrySettings {
    /// The entry expires on a date.
    pub expires: bool,
    /// The entry's auto-type differs from what a new entry gets: turned off, another
    /// sequence or obfuscation, or window associations.
    pub auto_type_customized: bool,
}

impl Editor {
    /// Reads `bytes`, opened with `header` and `key`, for editing. KDBX 3.1 and 4 both open;
    /// attachments are read wherever the file keeps them (the KDBX 4 inner header, KDBX 3
    /// `Meta/Binaries`, or inside an entry).
    ///
    /// # Errors
    /// The errors of [`crate::Database::open`].
    pub fn open(
        bytes: &[u8],
        header: &Header,
        key: &TransformedKey,
        limits: &ParseLimits,
    ) -> Result<Self, KdbxError> {
        let kdf_dictionary = kdf_dictionary_of(header)?;
        let limits = limits.clamped();
        let mut decrypted = decrypt_file(bytes, header, key, &limits)?;
        let binaries = std::mem::take(&mut decrypted.binaries);
        Self::from_decrypted(&decrypted, binaries, header, kdf_dictionary, &limits)
    }

    /// The editor of a file [`decrypt_file`] decrypted, with its inner-header attachments
    /// `binaries`, which the caller takes out of `decrypted` or copies. `limits` are clamped.
    pub(crate) fn from_decrypted(
        decrypted: &Decrypted,
        binaries: Vec<SecretBytes>,
        header: &Header,
        kdf_dictionary: VariantDictionary,
        limits: &ParseLimits,
    ) -> Result<Self, KdbxError> {
        let inner_stream = InnerStreamKind::from_id(decrypted.stream_id)?;
        let mut stream = InnerStream::new(inner_stream, &decrypted.stream_key)?;
        let inner_binaries = binaries
            .into_iter()
            .zip(&decrypted.binary_flags)
            .map(|(data, flags)| PoolBinary { flags: *flags, data })
            .collect();
        let mut pool = BinaryPool::from_inner_header(inner_binaries);
        let root = parse_tree(decrypted.xml()?, &mut stream, limits, &mut pool)?;
        if root.name != "KeePassFile" || root.child("Root").and_then(|r| r.child("Group")).is_none()
        {
            return Err(KdbxError::corrupt(
                "XML root",
                "KeePassFile with a Root group",
                root.name.chars().take(32).collect::<String>(),
            ));
        }
        let mut editor = Self {
            version: header.version(),
            cipher: header.cipher(),
            compression: header.compression(),
            kdf_dictionary,
            extra_header_fields: header.extra_fields.clone(),
            inner_stream,
            pool: pool.binaries,
            root,
            kdbx4_content_at_open: BTreeSet::new(),
        };
        if let Some(claimed) = editor.meta_text("HeaderHash") {
            check_header_hash(header, &decode_base64("HeaderHash", &claimed)?)?;
        }
        editor.check_references()?;
        editor.kdbx4_content_at_open = editor.kdbx4_only_content();
        Ok(editor)
    }

    /// The format version of the file this was read from, which a save keeps.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// What the document holds that KDBX 3.1 cannot, and the file did not hold when it was
    /// read: a save of a KDBX 3.1 file refuses it rather than turn the file into KDBX 4
    /// unasked. `None` for a KDBX 4 file, and for every change this editor makes to a KDBX
    /// 3.1 one; it is there for a caller to ask before a save, and for changes to come.
    #[must_use]
    pub fn needs_kdbx4(&self) -> Option<String> {
        if self.version.major >= 4 {
            return None;
        }
        let added: Vec<&str> =
            self.kdbx4_only_content().difference(&self.kdbx4_content_at_open).copied().collect();
        (!added.is_empty()).then(|| added.join(", "))
    }

    /// The kinds of content only KDBX 4 defines, as KeePass 2 decides when a file must be
    /// KDBX 4: custom data of a group or an entry, a previous parent group (4.1), tags on a
    /// group (4.1).
    fn kdbx4_only_content(&self) -> BTreeSet<&'static str> {
        fn walk(element: &Element, found: &mut BTreeSet<&'static str>) {
            let is_group = element.name == "Group";
            let custom_data =
                element.child("CustomData").is_some_and(|data| data.elements().next().is_some());
            match element.name.as_str() {
                "Group" | "Entry" if custom_data => {
                    found.insert(if is_group {
                        "custom data of a group"
                    } else {
                        "custom data of an entry"
                    });
                }
                _ => {}
            }
            if matches!(element.name.as_str(), "Group" | "Entry")
                && element.child("PreviousParentGroup").is_some()
            {
                found.insert("the group an item was in before the recycle bin");
            }
            if is_group && element.child_text("Tags").is_some_and(|tags| !tags.trim().is_empty()) {
                found.insert("tags of a group");
            }
            for child in element.elements() {
                if matches!(child.name.as_str(), "Group" | "Entry" | "History") {
                    walk(child, found);
                }
            }
        }
        let mut found = BTreeSet::new();
        if let Some(root) = self.root_group() {
            walk(root, &mut found);
        }
        found
    }

    /// A time as this file's version spells it.
    fn stamp(&self, unix: i64) -> String {
        TimeSpelling::of_major_version(self.version.major).format(unix)
    }

    /// Whether moves to the recycle bin record `PreviousParentGroup` (KDBX 4.1 and later).
    fn records_previous_parent(&self) -> bool {
        self.version >= PREVIOUS_PARENT_VERSION
    }

    /// Whether [`Change::Remove`] deletes an entry for good, which is what it does when the
    /// database has its recycle bin turned off, instead of moving it to the bin. A restore
    /// cannot bring such an entry back.
    #[must_use]
    pub fn remove_deletes_for_good(&self) -> bool {
        !self.recycle_bin_enabled()
    }

    /// Every attachment reference must name a binary of the pool: a save renumbers them.
    fn check_references(&self) -> Result<(), KdbxError> {
        for reference in crate::tree::attachment_references(&self.root) {
            let known = reference.parse::<usize>().is_ok_and(|index| index < self.pool.len());
            if !known {
                return Err(KdbxError::corrupt(
                    "attachment reference",
                    format!("an index below {}", self.pool.len()),
                    reference.chars().take(16).collect::<String>(),
                ));
            }
        }
        Ok(())
    }

    // ----- navigation -----

    fn root_group(&self) -> Option<&Element> {
        self.root.child("Root").and_then(|root| root.child("Group"))
    }

    fn root_group_mut(&mut self) -> Option<&mut Element> {
        self.root.child_mut("Root").and_then(|root| root.child_mut("Group"))
    }

    fn meta_text(&self, name: &str) -> Option<String> {
        self.root.child("Meta").and_then(|meta| meta.child_text(name))
    }

    fn meta_number(&self, name: &str, default: i64) -> i64 {
        self.meta_text(name).and_then(|text| text.trim().parse().ok()).unwrap_or(default)
    }

    fn recycle_bin_enabled(&self) -> bool {
        self.meta_text("RecycleBinEnabled")
            .is_none_or(|text| text.trim().eq_ignore_ascii_case("true"))
    }

    /// Whether the database protects the standard string `key` (Meta `MemoryProtection`).
    fn default_protection(&self, key: &str) -> bool {
        let element = match key {
            "Title" => "ProtectTitle",
            "UserName" => "ProtectUserName",
            "Password" => "ProtectPassword",
            "URL" => "ProtectURL",
            "Notes" => "ProtectNotes",
            _ => return false,
        };
        let configured = self
            .root
            .child("Meta")
            .and_then(|meta| meta.child("MemoryProtection"))
            .and_then(|protection| protection.child_text(element))
            .map(|text| text.trim().eq_ignore_ascii_case("true"));
        configured.unwrap_or(key == "Password")
    }

    /// The path, as child indexes from the root group, of each entry of identifier `uuid`
    /// outside any history, in document order. One without an identifier has the nil one, as
    /// [`crate::Database`] reads it.
    fn entry_paths(&self, uuid: Uuid) -> Vec<Vec<usize>> {
        fn walk(group: &Element, uuid: Uuid, path: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
            for (index, node) in group.children.iter().enumerate() {
                let Node::Element(child) = node else { continue };
                path.push(index);
                match child.name.as_str() {
                    "Entry" if element_uuid(child).unwrap_or_default() == uuid => {
                        out.push(path.clone());
                    }
                    "Group" => walk(child, uuid, path, out),
                    _ => {}
                }
                path.pop();
            }
        }
        let mut out = Vec::new();
        if let Some(root) = self.root_group() {
            walk(root, uuid, &mut Vec::new(), &mut out);
        }
        out
    }

    /// The path of entry `uuid`, which must be the only one of that identifier: a change or
    /// a question about one of several would be answered from another. An entry without an
    /// identifier reads as the nil one, so that names none either.
    fn own_entry_path(&self, uuid: Uuid) -> Result<Vec<usize>, EditError> {
        let mut paths = self.entry_paths(uuid);
        let received = match paths.len() {
            _ if uuid.is_nil() => "none".to_owned(),
            0 => return Err(not_found_entry(uuid)),
            1 => return paths.pop().ok_or_else(|| not_found_entry(uuid)),
            several => format!("one that {several} entries have"),
        };
        Err(EditError::Invalid(format!(
            "(entry {uuid}): expected an entry with an identifier (UUID) of its own | received: \
             {received}; duplicate it in a KeePass program, which gives the copy its own"
        )))
    }

    /// Refuses entry `uuid` as a change to it is refused when it is not in the database or
    /// does not have an identifier of its own.
    ///
    /// # Errors
    /// [`EditError::NotFound`] and [`EditError::Invalid`], in that order.
    pub fn check_entry_id(&self, uuid: Uuid) -> Result<(), EditError> {
        self.own_entry_path(uuid).map(drop)
    }

    /// [`Self::own_entry_path`], without the reason when there is none.
    fn entry_path(&self, uuid: Uuid) -> Option<Vec<usize>> {
        self.own_entry_path(uuid).ok()
    }

    /// The path of group `uuid`; empty for the root group.
    fn group_path(&self, uuid: Uuid) -> Option<Vec<usize>> {
        fn walk(group: &Element, uuid: Uuid, path: &mut Vec<usize>) -> bool {
            for (index, node) in group.children.iter().enumerate() {
                let Node::Element(child) = node else { continue };
                if child.name != "Group" {
                    continue;
                }
                path.push(index);
                if element_uuid(child) == Some(uuid) || walk(child, uuid, path) {
                    return true;
                }
                path.pop();
            }
            false
        }
        let root = self.root_group()?;
        if element_uuid(root) == Some(uuid) {
            return Some(Vec::new());
        }
        let mut path = Vec::new();
        walk(root, uuid, &mut path).then_some(path)
    }

    fn element_at(&self, path: &[usize]) -> Option<&Element> {
        let mut current = self.root_group()?;
        for index in path {
            current = match current.children.get(*index)? {
                Node::Element(child) => child,
                Node::Text(_) => return None,
            };
        }
        Some(current)
    }

    fn element_at_mut(&mut self, path: &[usize]) -> Option<&mut Element> {
        let mut current = self.root_group_mut()?;
        for index in path {
            current = match current.children.get_mut(*index)? {
                Node::Element(child) => child,
                Node::Text(_) => return None,
            };
        }
        Some(current)
    }

    /// The identifier of the recycle bin group, when the file names one that exists below
    /// the root. A file naming the root group has no bin: everything would be in it, and
    /// emptying it would delete the whole database.
    fn recycle_bin(&self) -> Option<Uuid> {
        let uuid = parse_uuid_text(&self.meta_text("RecycleBinUUID")?)?;
        let below_root = self.group_path(uuid).is_some_and(|path| !path.is_empty());
        (!uuid.is_nil() && below_root).then_some(uuid)
    }

    /// Whether the entry or group at `path` is the bin or lies under it.
    fn path_is_in_bin(&self, path: &[usize], bin: Uuid) -> bool {
        (0..=path.len()).any(|depth| {
            path.get(..depth).and_then(|prefix| self.element_at(prefix)).is_some_and(|element| {
                element.name == "Group" && element_uuid(element) == Some(bin)
            })
        })
    }

    fn entry(&self, uuid: Uuid) -> Option<&Element> {
        self.entry_path(uuid).and_then(|path| self.element_at(&path))
    }

    /// Whether the entry `uuid` is in the recycle bin, or in a group under it.
    fn entry_is_in_bin(&self, uuid: Uuid) -> bool {
        self.entry_path(uuid)
            .zip(self.recycle_bin())
            .is_some_and(|(path, bin)| self.path_is_in_bin(&path, bin))
    }

    /// The conflict for a change made on `base` to an entry another program has since moved
    /// to the recycle bin: an edit would land in the bin, out of the user's sight, and a
    /// removal has nothing left to do. `None` when the entry is not newly binned.
    fn trashed_since(&self, base: &Editor, uuid: Uuid) -> Option<EditError> {
        (self.entry_is_in_bin(uuid) && !base.entry_is_in_bin(uuid)).then(|| {
            EditError::Conflict(format!(
                "(entry {uuid}): expected it outside the recycle bin as when the file was read | \
                 received: an entry another program moved to the recycle bin since; restore it, \
                 then repeat the change"
            ))
        })
    }

    fn pool_digest(&self, reference: &str) -> [u8; 32] {
        let data = reference.parse::<usize>().ok().and_then(|index| self.pool.get(index));
        Sha256::digest(data.map_or(&[][..], |binary| binary.data.expose())).into()
    }

    fn content_of(&self, entry: &Element) -> EntryContent {
        let mut strings = Vec::new();
        let mut attachments = Vec::new();
        for child in entry.elements() {
            match child.name.as_str() {
                "String" => {
                    let value = child.child("Value");
                    strings.push((
                        child.child_text("Key").unwrap_or_default(),
                        Zeroizing::new(value.map(Element::text).unwrap_or_default()),
                        value.is_some_and(|value| value.flag("Protected")),
                    ));
                }
                "Binary" => {
                    let reference =
                        child.child("Value").and_then(|value| value.attribute("Ref")).unwrap_or("");
                    attachments.push((
                        child.child_text("Key").unwrap_or_default(),
                        self.pool_digest(reference),
                    ));
                }
                _ => {}
            }
        }
        EntryContent { strings, attachments, tags: entry.child_text("Tags").unwrap_or_default() }
    }

    fn describe(entry: &Element, uuid: Uuid) -> String {
        format!("{:?} ({uuid})", title_of(entry))
    }

    // ----- changes -----

    /// Applies `change`.
    ///
    /// # Errors
    /// [`EditError::NotFound`] for an entry or group that is not there,
    /// [`EditError::Invalid`] for a change that cannot be made. Nothing is changed then.
    pub fn apply(&mut self, change: &Change, context: &Context) -> Result<Applied, EditError> {
        match change {
            Change::Add(entry) => self.add_entry(entry, context),
            Change::Edit { uuid, edit } => self.edit_entry(*uuid, edit, context),
            Change::Remove { uuid } => self.remove_entry(*uuid, context),
            Change::Restore { uuid } => self.restore_entry(*uuid, context),
            Change::MoveEntry { uuid, group } => self.move_entry(*uuid, *group, context),
            Change::RestoreHistory { uuid, index } => self.restore_history(*uuid, *index, context),
            Change::RemoveHistory { uuid, index } => self.remove_history(*uuid, *index),
            Change::AddGroup(group) => self.add_group(group, context),
            Change::EditGroup { uuid, edit } => self.edit_group(*uuid, edit, context),
            Change::MoveGroup { uuid, parent } => self.move_group(*uuid, *parent, context),
            Change::RemoveGroup { uuid } => self.remove_group(*uuid, context),
            Change::RestoreGroup { uuid } => self.restore_group(*uuid, context),
            Change::EmptyRecycleBin => self.empty_recycle_bin(context),
            Change::EditSettings(edit) => self.edit_settings(edit, context),
        }
    }

    /// Applies `change`, made on `base`, to this database, which another client saved after
    /// `base`. See the module documentation for the rule.
    ///
    /// # Errors
    /// [`EditError::Conflict`] when the other client changed what the change would
    /// overwrite; the errors of [`Editor::apply`] otherwise. Nothing is changed then.
    pub fn apply_over(
        &mut self,
        base: &Editor,
        change: &Change,
        context: &Context,
    ) -> Result<Applied, EditError> {
        if let Change::Edit { uuid, .. }
        | Change::Remove { uuid }
        | Change::Restore { uuid }
        | Change::MoveEntry { uuid, .. }
        | Change::RestoreHistory { uuid, .. }
        | Change::RemoveHistory { uuid, .. } = change
            && let Err(shared @ EditError::Invalid(_)) = self.check_entry_id(*uuid)
        {
            return Err(shared);
        }
        match change {
            Change::Add(_) => {}
            Change::Edit { uuid, edit } => self.check_edit_against(base, *uuid, edit)?,
            Change::Remove { uuid } => self.check_remove_against(base, *uuid)?,
            Change::Restore { uuid } => {
                let Some(path) = self.entry_path(*uuid) else {
                    return Err(EditError::Conflict(format!(
                        "(entry {uuid}): expected it in the recycle bin of the file as it is now \
                         | received: no such entry; another program removed it from the file \
                         after it was read"
                    )));
                };
                if !self.recycle_bin().is_some_and(|bin| self.path_is_in_bin(&path, bin)) {
                    return Err(EditError::Conflict(format!(
                        "(entry {uuid}): expected it in the recycle bin of the file as it is now \
                         | received: an entry outside it; another program restored it after the \
                         file was read"
                    )));
                }
            }
            Change::MoveEntry { uuid, group } => {
                self.check_move_entry_against(base, *uuid, *group)?
            }
            Change::RestoreHistory { uuid, index } => {
                self.check_restore_history_against(base, *uuid, *index)?;
            }
            Change::RemoveHistory { uuid, index } => {
                self.check_remove_history_against(base, *uuid, *index)?;
            }
            Change::AddGroup(group) => self.check_add_group_against(base, group)?,
            Change::EditGroup { uuid, edit } => self.check_edit_group_against(base, *uuid, edit)?,
            Change::MoveGroup { uuid, parent } => {
                self.check_move_group_against(base, *uuid, *parent)?;
            }
            Change::RemoveGroup { uuid } => self.check_remove_group_against(base, *uuid)?,
            Change::RestoreGroup { uuid } => self.check_restore_group_against(*uuid)?,
            Change::EmptyRecycleBin => self.check_empty_bin_against(base)?,
            Change::EditSettings(edit) => self.check_edit_settings_against(base, edit)?,
        }
        self.apply(change, context)
    }

    fn check_edit_against(
        &self,
        base: &Editor,
        uuid: Uuid,
        edit: &EntryEdit,
    ) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.entry(uuid), self.entry(uuid)) else {
            return Err(gone_entry(uuid));
        };
        if let Some(trashed) = self.trashed_since(base, uuid) {
            return Err(trashed);
        }
        let (was, is) = (base.content_of(read), self.content_of(now));
        let mut changed_elsewhere: BTreeSet<String> = BTreeSet::new();
        // A field the other client changed is only in the way when it does not already hold
        // what this edit wants it to hold.
        for field in &edit.set_fields {
            let key = field.key.as_str();
            let wanted = is.string(key).is_some_and(|(value, _)| value == field.value.as_str());
            if was.string(key) != is.string(key) && !wanted {
                changed_elsewhere.insert(key.to_owned());
            }
        }
        for key in &edit.remove_fields {
            if was.string(key) != is.string(key) && is.string(key).is_some() {
                changed_elsewhere.insert(key.clone());
            }
        }
        for attachment in &edit.set_attachments {
            let wanted: [u8; 32] = Sha256::digest(&*attachment.data).into();
            let name = attachment.name.as_str();
            if was.attachment(name) != is.attachment(name) && is.attachment(name) != Some(&wanted) {
                changed_elsewhere.insert(format!("attachment {name}"));
            }
        }
        for name in &edit.remove_attachments {
            if was.attachment(name) != is.attachment(name) && is.attachment(name).is_some() {
                changed_elsewhere.insert(format!("attachment {name}"));
            }
        }
        if let Some(tags) = &edit.tags
            && was.tags != is.tags
            && is.tags != tags.join(";")
        {
            changed_elsewhere.insert("tags".to_owned());
        }
        if changed_elsewhere.is_empty() {
            return Ok(());
        }
        Err(EditError::Conflict(format!(
            "(entry {}): expected the fields this edit changes to be as they were when the file \
             was read | received: {} changed in the file since; read it again and repeat the \
             edit",
            Self::describe(now, uuid),
            changed_elsewhere.into_iter().collect::<Vec<_>>().join(", ")
        )))
    }

    /// A removal moves to the recycle bin or deletes for good by the bin's setting, so it
    /// goes ahead only under the setting the user saw.
    fn check_bin_setting_against(&self, base: &Editor) -> Result<(), EditError> {
        let on_or_off = |on: bool| if on { "on" } else { "off" };
        let (was, is) = (base.recycle_bin_enabled(), self.recycle_bin_enabled());
        if was == is {
            return Ok(());
        }
        Err(EditError::Conflict(format!(
            "(recycle bin): expected it turned {} as when the file was read | received: {}, \
             which another program set since; check the setting, then repeat the removal",
            on_or_off(was),
            on_or_off(is)
        )))
    }

    fn check_remove_against(&self, base: &Editor, uuid: Uuid) -> Result<(), EditError> {
        let (Some(read), Some(now)) = (base.entry(uuid), self.entry(uuid)) else {
            return Err(gone_entry(uuid));
        };
        if let Some(trashed) = self.trashed_since(base, uuid) {
            return Err(trashed);
        }
        self.check_bin_setting_against(base)?;
        if base.content_of(read) != self.content_of(now) {
            return Err(EditError::Conflict(format!(
                "(entry {}): expected it as it was when the file was read | received: an entry \
                 another program edited since; check it, then remove it",
                Self::describe(now, uuid)
            )));
        }
        Ok(())
    }

    fn add_entry(&mut self, new: &NewEntry, context: &Context) -> Result<Applied, EditError> {
        if !self.entry_paths(new.uuid).is_empty() {
            return Err(EditError::Invalid(format!(
                "(entry {}): expected a new identifier | received: one the database has",
                new.uuid
            )));
        }
        let group_path = match new.group {
            Some(group) => self.changeable_group(group)?,
            None => Vec::new(),
        };
        if let Some(bin) = self.recycle_bin()
            && self.path_is_in_bin(&group_path, bin)
        {
            return Err(EditError::Invalid(
                "(new entry): expected a group outside the recycle bin | received: the bin or a \
                 group in it"
                    .to_owned(),
            ));
        }
        let mut entry = Element::new("Entry");
        entry.push(Element::leaf("UUID", &uuid_text(new.uuid)));
        entry.push(Element::leaf("IconID", "0"));
        entry.push(Element::leaf("ForegroundColor", ""));
        entry.push(Element::leaf("BackgroundColor", ""));
        entry.push(Element::leaf("OverrideURL", ""));
        entry.push(Element::leaf("Tags", &new.tags.join(";")));
        entry.push(times_element(&self.stamp(context.now)));
        for field in &new.fields {
            let protected = field.protected.unwrap_or_else(|| self.default_protection(&field.key));
            entry.push(string_element(&field.key, &field.value, protected));
        }
        for attachment in &new.attachments {
            let index = self.add_to_pool(attachment);
            entry.push(binary_element(&attachment.name, index));
        }
        let mut auto_type = Element::new("AutoType");
        auto_type.push(Element::leaf("Enabled", "True"));
        auto_type.push(Element::leaf("DataTransferObfuscation", "0"));
        auto_type.push(Element::leaf("DefaultSequence", ""));
        entry.push(auto_type);
        if !new.history.is_empty() {
            let mut history = Element::new("History");
            for earlier in &new.history {
                let mut item = entry.clone();
                set_string(&mut item, &earlier.password, self.default_protection("Password"));
                touch_modified(&mut item, &self.stamp(earlier.saved.unwrap_or(context.now)));
                history.push(item);
            }
            self.trim_history(&mut history);
            entry.push(history);
        }
        let group = self.element_at_mut(&group_path).ok_or_else(|| {
            EditError::NotFound("(group): expected the group just found | received: none".into())
        })?;
        insert_before_subgroups(group, entry);
        Ok(Applied::Changed)
    }

    fn add_to_pool(&mut self, attachment: &NewAttachment) -> usize {
        self.pool.push(PoolBinary {
            // Protected in memory, as KeePass writes attachments.
            flags: 1,
            data: SecretBytes::new(attachment.data.clone()),
        });
        self.pool.len() - 1
    }

    fn edit_entry(
        &mut self,
        uuid: Uuid,
        edit: &EntryEdit,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let path = self.own_entry_path(uuid)?;
        let before = self.element_at(&path).cloned().ok_or_else(|| not_found_entry(uuid))?;
        let content_before = self.content_of(&before);
        let pool_start = self.pool.len();
        let new_indexes: Vec<usize> =
            edit.set_attachments.iter().map(|attachment| self.add_to_pool(attachment)).collect();

        let mut entry = before.clone();
        for field in &edit.set_fields {
            set_string(&mut entry, field, self.default_protection(&field.key));
        }
        for key in &edit.remove_fields {
            remove_string(&mut entry, key);
        }
        for (attachment, index) in edit.set_attachments.iter().zip(&new_indexes) {
            set_binary(&mut entry, &attachment.name, *index);
        }
        for name in &edit.remove_attachments {
            remove_binary(&mut entry, name);
        }
        if let Some(tags) = &edit.tags {
            entry.set_child_text("Tags", &tags.join(";"));
        }
        let content_changed = self.content_of(&entry) != content_before;
        if !content_changed && edit.earlier_passwords.is_empty() {
            // Nothing the entry holds differs: no history item, no new time.
            self.pool.truncate(pool_start);
            return Ok(Applied::Unchanged);
        }
        // The state before the edit, without its own history, goes to the history.
        let mut old = before;
        old.remove_children("History");
        let mut history =
            entry.child("History").cloned().unwrap_or_else(|| Element::new("History"));
        // The passwords the entry never held, older than the state before the edit.
        for earlier in &edit.earlier_passwords {
            let mut item = old.clone();
            set_string(&mut item, earlier, self.default_protection("Password"));
            history.push(item);
        }
        // An edit that changed nothing else has no state of its own to add: it would equal
        // the entry.
        if content_changed {
            history.push(old);
        }
        self.trim_history(&mut history);
        entry.remove_children("History");
        entry.push(history);
        touch_modified(&mut entry, &self.stamp(context.now));
        let slot = self.element_at_mut(&path).ok_or_else(|| not_found_entry(uuid))?;
        *slot = entry;
        Ok(Applied::Changed)
    }

    /// Drops the oldest history items past `HistoryMaxItems`, then past `HistoryMaxSize`.
    /// A negative setting means no limit.
    fn trim_history(&self, history: &mut Element) {
        let max_items = self.meta_number("HistoryMaxItems", DEFAULT_HISTORY_MAX_ITEMS);
        let max_size = self.meta_number("HistoryMaxSize", DEFAULT_HISTORY_MAX_SIZE);
        let mut kept: Vec<Node> = std::mem::take(&mut history.children);
        if let Ok(limit) = usize::try_from(max_items) {
            let excess = kept.len().saturating_sub(limit);
            kept.drain(..excess);
        }
        if let Ok(limit) = usize::try_from(max_size) {
            let sizes: Vec<usize> = kept
                .iter()
                .map(|node| match node {
                    Node::Element(item) => self.entry_size(item),
                    Node::Text(_) => 0,
                })
                .collect();
            let mut total: usize = sizes.iter().sum();
            let mut drop_count = 0;
            for size in &sizes {
                if total <= limit {
                    break;
                }
                total -= size;
                drop_count += 1;
            }
            kept.drain(..drop_count);
        }
        history.children = kept;
    }

    /// Whether an edit of entry `uuid` leaves the entry as it is now in its history, and with
    /// it `earlier_password`, when given, as the [`EntryEdit::earlier_passwords`] of the
    /// edit: the history limits have room for both. `false` for an entry that is not there.
    #[must_use]
    pub fn edit_keeps_old_values(&self, uuid: Uuid, earlier_password: Option<&str>) -> bool {
        let Some(mut old) = self.entry(uuid).cloned() else { return false };
        old.remove_children("History");
        // The newest items, which [`Editor::trim_history`] drops last, so what the history
        // holds already does not count.
        let mut history = Element::new("History");
        if let Some(password) = earlier_password {
            let mut item = old.clone();
            set_string(&mut item, &NewField::new("Password", password), false);
            history.push(item);
        }
        history.push(old);
        let added = history.children.len();
        self.trim_history(&mut history);
        history.children.len() == added
    }

    /// What a history item counts as for `HistoryMaxSize`: its strings and attachments.
    fn entry_size(&self, entry: &Element) -> usize {
        let length = |element: &Element, name| element.child(name).map_or(0, Element::text_len);
        entry
            .elements()
            .map(|child| match child.name.as_str() {
                "String" => length(child, "Key") + length(child, "Value"),
                "Binary" => child
                    .child("Value")
                    .and_then(|value| value.attribute("Ref"))
                    .and_then(|reference| reference.parse::<usize>().ok())
                    .and_then(|index| self.pool.get(index))
                    .map_or(0, |binary| binary.data.len()),
                _ => 0,
            })
            .sum()
    }

    fn remove_entry(&mut self, uuid: Uuid, context: &Context) -> Result<Applied, EditError> {
        let path = self.own_entry_path(uuid)?;
        if self.is_in_bin(&path) {
            return Err(EditError::Invalid(format!(
                "(entry {uuid}): expected an entry outside the recycle bin | received: one in it"
            )));
        }
        if self.remove_deletes_for_good() {
            let entry = self.detach(&path).ok_or_else(|| not_found_entry(uuid))?;
            self.record_deletions(&[entry], context.now);
            return Ok(Applied::Changed);
        }
        let parent = self.parent_uuid(&path);
        // A bin made here goes last under the root, so the path still holds.
        let bin = self.ensure_recycle_bin(context)?;
        let mut entry = self.detach(&path).ok_or_else(|| not_found_entry(uuid))?;
        touch_location(&mut entry, &self.stamp(context.now));
        // KDBX 4.1 remembers where the entry was, for a restore.
        if self.records_previous_parent()
            && let Some(parent) = parent
        {
            entry.set_child_text("PreviousParentGroup", &uuid_text(parent));
        }
        self.attach(bin, entry)?;
        Ok(Applied::Changed)
    }

    /// The recycle bin group, made under the root group and named in `Meta` when the file
    /// has none. Refused, before anything changes, when the spare identifier is already a
    /// group's or an entry's: two groups with one identifier would make that one the bin.
    fn ensure_recycle_bin(&mut self, context: &Context) -> Result<Uuid, EditError> {
        if let Some(bin) = self.recycle_bin() {
            return Ok(bin);
        }
        let bin = context.spare_uuid;
        if bin.is_nil() || self.group_path(bin).is_some() || !self.entry_paths(bin).is_empty() {
            return Err(EditError::Invalid(format!(
                "(recycle bin {bin}): expected a new identifier for the recycle bin | received: \
                 one the database has, or the nil identifier"
            )));
        }
        let now = self.stamp(context.now);
        let group = group_element(bin, "Recycle Bin", "", RECYCLE_BIN_ICON, "false", &now);
        if let Some(root) = self.root_group_mut() {
            root.push(group);
        }
        if let Some(meta) = self.root.child_mut("Meta") {
            meta.set_child_text("RecycleBinUUID", &uuid_text(bin));
            meta.set_child_text("RecycleBinChanged", &now);
        }
        Ok(bin)
    }

    /// Notes every entry and group of `removed`, taken out of the document already, in
    /// `Root/DeletedObjects`, which tells another client that merges not to bring them back.
    /// An identifier something left in the document still has is not noted: that client
    /// would delete what has it.
    fn record_deletions(&mut self, removed: &[Element], now: i64) {
        fn walk(element: &Element, skipped: &mut HashSet<Uuid>, out: &mut Vec<Uuid>) {
            out.extend(element_uuid(element).filter(|uuid| skipped.insert(*uuid)));
            if element.name == "Group" {
                for child in element.elements() {
                    if matches!(child.name.as_str(), "Group" | "Entry") {
                        walk(child, skipped, out);
                    }
                }
            }
        }
        let groups = self.groups().into_iter().map(|group| group.uuid);
        // And the nil one, which names nothing.
        let mut skipped: HashSet<Uuid> =
            self.entry_uuids().into_iter().chain(groups).chain([Uuid::default()]).collect();
        let mut noted = Vec::new();
        for element in removed {
            walk(element, &mut skipped, &mut noted);
        }
        let now = self.stamp(now);
        let Some(root) = self.root.child_mut("Root") else { return };
        if !noted.is_empty() && root.child("DeletedObjects").is_none() {
            root.push(Element::new("DeletedObjects"));
        }
        let Some(objects) = root.child_mut("DeletedObjects") else { return };
        for uuid in noted {
            let mut deleted = Element::new("DeletedObject");
            deleted.push(Element::leaf("UUID", &uuid_text(uuid)));
            deleted.push(Element::leaf("DeletionTime", &now));
            objects.push(deleted);
        }
    }

    fn restore_entry(&mut self, uuid: Uuid, context: &Context) -> Result<Applied, EditError> {
        let path = self.own_entry_path(uuid)?;
        let Some(bin) = self.recycle_bin().filter(|bin| self.path_is_in_bin(&path, *bin)) else {
            return Err(EditError::Invalid(format!(
                "(entry {uuid}): expected an entry in the recycle bin | received: one outside it"
            )));
        };
        let origin = self
            .entry(uuid)
            .and_then(|entry| entry.child_text("PreviousParentGroup"))
            .and_then(|text| parse_uuid_text(&text))
            .and_then(|group| self.changeable_group(group).ok())
            .filter(|group_path| !self.path_is_in_bin(group_path, bin));
        let mut entry = self.detach(&path).ok_or_else(|| not_found_entry(uuid))?;
        entry.remove_children("PreviousParentGroup");
        touch_location(&mut entry, &self.stamp(context.now));
        // The root group when the file does not say where the entry was.
        let target = origin.unwrap_or_default();
        let group = self.element_at_mut(&target).ok_or_else(|| not_found_entry(uuid))?;
        insert_before_subgroups(group, entry);
        Ok(Applied::Changed)
    }

    /// The identifiers of the entries outside any history, for callers that check what a
    /// change touched.
    #[must_use]
    pub fn entry_uuids(&self) -> Vec<Uuid> {
        fn walk(group: &Element, out: &mut Vec<Uuid>) {
            for child in group.elements() {
                match child.name.as_str() {
                    "Entry" => out.extend(element_uuid(child)),
                    "Group" => walk(child, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        if let Some(root) = self.root_group() {
            walk(root, &mut out);
        }
        out
    }

    /// The expiry and auto-type settings of entry `uuid`; the defaults for an entry that
    /// is not there.
    #[must_use]
    pub fn settings_of(&self, uuid: Uuid) -> EntrySettings {
        let Some(entry) = self.entry(uuid) else { return EntrySettings::default() };
        let is_true =
            |text: Option<String>| text.is_some_and(|text| text.eq_ignore_ascii_case("true"));
        let expires = is_true(entry.child("Times").and_then(|times| times.child_text("Expires")));
        // The settings a new entry is written with (see `add_entry`) are the defaults.
        let auto_type_customized = entry.child("AutoType").is_some_and(|auto_type| {
            let text = |name: &str| auto_type.child_text(name).unwrap_or_default();
            !text("Enabled").eq_ignore_ascii_case("true")
                || !matches!(text("DataTransferObfuscation").as_str(), "" | "0")
                || !text("DefaultSequence").is_empty()
                || auto_type.elements().any(|child| child.name == "Association")
        });
        EntrySettings { expires, auto_type_customized }
    }

    /// The elements of entry `uuid` that hold something a new entry does not, by element
    /// name, in document order: an icon, colours, an override URL, plugin data, a quality
    /// check turned off, and any element this crate does not know. The strings, the
    /// attachments, the tags, the times, the auto-type and the history are left out: other
    /// calls report them. Empty for an entry that is not there.
    #[must_use]
    pub fn customized_elements(&self, uuid: Uuid) -> Vec<String> {
        let Some(entry) = self.entry(uuid) else { return Vec::new() };
        let nil_uuid = uuid_text(Uuid::from_bytes([0; 16]));
        entry
            .elements()
            .filter(|child| {
                let text = child.text();
                let text = text.trim();
                match child.name.as_str() {
                    // Reported elsewhere, or what every entry has.
                    "UUID"
                    | "String"
                    | "Binary"
                    | "Tags"
                    | "Times"
                    | "AutoType"
                    | "History"
                    | "PreviousParentGroup" => false,
                    "IconID" => !matches!(text, "" | "0"),
                    "CustomIconUUID" => !text.is_empty() && text != nil_uuid,
                    "ForegroundColor" | "BackgroundColor" | "OverrideURL" => !text.is_empty(),
                    "CustomData" => child.elements().next().is_some(),
                    "QualityCheck" => !text.eq_ignore_ascii_case("true"),
                    _ => true,
                }
            })
            .map(|child| child.name.clone())
            .collect()
    }

    /// How many history items each entry has, by identifier, from one walk of the document. An
    /// entry without an identifier has the nil one; of several with one, the last counts.
    #[must_use]
    pub fn history_counts(&self) -> HashMap<Uuid, usize> {
        fn walk(group: &Element, out: &mut HashMap<Uuid, usize>) {
            for child in group.elements() {
                match child.name.as_str() {
                    "Entry" => {
                        let history = child.child("History");
                        let count = history.map_or(0, |history| history.elements().count());
                        out.insert(element_uuid(child).unwrap_or_default(), count);
                    }
                    "Group" => walk(child, out),
                    _ => {}
                }
            }
        }
        let mut out = HashMap::new();
        if let Some(root) = self.root_group() {
            walk(root, &mut out);
        }
        out
    }

    /// The history of entry `uuid`, oldest first, as the titles and modification times of its
    /// items: `(title, unix seconds)`.
    #[must_use]
    pub fn history_of(&self, uuid: Uuid) -> Vec<(String, Option<i64>)> {
        let Some(entry) = self.entry(uuid) else { return Vec::new() };
        entry
            .child("History")
            .into_iter()
            .flat_map(Element::elements)
            .map(|item| (title_of(item), modified_at(item)))
            .collect()
    }

    /// The pool, renumbered for a save: the binaries that entries (history included)
    /// refer to, in order of first reference and without duplicates, and the new index of
    /// each old one.
    pub(crate) fn compact_pool(&self) -> (Vec<&PoolBinary>, HashMap<String, String>) {
        let mut kept: Vec<&PoolBinary> = Vec::new();
        let mut by_digest: HashMap<[u8; 32], usize> = HashMap::new();
        let mut mapping = HashMap::new();
        for reference in crate::tree::attachment_references(&self.root) {
            if mapping.contains_key(&reference) {
                continue;
            }
            let Some(binary) =
                reference.parse::<usize>().ok().and_then(|index| self.pool.get(index))
            else {
                continue;
            };
            let digest: [u8; 32] = Sha256::digest(binary.data.expose()).into();
            let new_index = *by_digest.entry(digest).or_insert_with(|| {
                kept.push(binary);
                kept.len() - 1
            });
            mapping.insert(reference, new_index.to_string());
        }
        (kept, mapping)
    }
}

fn not_found_entry(uuid: Uuid) -> EditError {
    EditError::NotFound(format!(
        "(entry {uuid}): expected an entry of the database | received: none"
    ))
}

/// The refusal of a change to an entry the file as it is now no longer holds.
fn gone_entry(uuid: Uuid) -> EditError {
    EditError::Conflict(format!(
        "(entry {uuid}): expected it in the file as it is now | received: no such entry; \
         another program deleted it after the file was read"
    ))
}

/// The base64 text KDBX keeps an identifier in.
pub(crate) fn uuid_text(uuid: Uuid) -> String {
    STANDARD.encode(uuid.as_bytes())
}

fn parse_uuid_text(text: &str) -> Option<Uuid> {
    let bytes = decode_base64("UUID", text).ok()?;
    <[u8; 16]>::try_from(bytes.as_slice()).ok().map(Uuid::from_bytes)
}

fn element_uuid(element: &Element) -> Option<Uuid> {
    parse_uuid_text(&element.child_text("UUID")?)
}

/// The `Title` of `entry`, empty when it has none.
fn title_of(entry: &Element) -> String {
    entry
        .elements()
        .filter(|child| child.name == "String")
        .find(|child| child.child_text("Key").as_deref() == Some("Title"))
        .and_then(|child| child.child_text("Value"))
        .unwrap_or_default()
}

/// When `element`, an entry or a group, was last modified, from its `Times`.
fn modified_at(element: &Element) -> Option<i64> {
    element
        .child("Times")
        .and_then(|times| times.child_text("LastModificationTime"))
        .and_then(|text| crate::time::parse_time(&text))
}

/// A new `Times` element, every time `now` (already spelled for the file's version).
fn times_element(now: &str) -> Element {
    let mut times = Element::new("Times");
    for name in ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime"] {
        times.push(Element::leaf(name, now));
    }
    times.push(Element::leaf("Expires", "False"));
    times.push(Element::leaf("UsageCount", "0"));
    times.push(Element::leaf("LocationChanged", now));
    times
}

/// A new, empty group as KeePass clients write one. `searching` is its `EnableSearching`:
/// `null` takes the parent's setting, and the recycle bin has `false`. `now` is already
/// spelled for the file's version.
fn group_element(
    uuid: Uuid,
    name: &str,
    notes: &str,
    icon: u32,
    searching: &str,
    now: &str,
) -> Element {
    let mut group = Element::new("Group");
    group.push(Element::leaf("UUID", &uuid_text(uuid)));
    group.push(Element::leaf("Name", name));
    group.push(Element::leaf("Notes", notes));
    group.push(Element::leaf("IconID", &icon.to_string()));
    group.push(times_element(now));
    group.push(Element::leaf("IsExpanded", "True"));
    group.push(Element::leaf("DefaultAutoTypeSequence", ""));
    group.push(Element::leaf("EnableAutoType", "null"));
    group.push(Element::leaf("EnableSearching", searching));
    group.push(Element::leaf("LastTopVisibleEntry", &uuid_text(Uuid::default())));
    group
}

fn touch_modified(entry: &mut Element, now: &str) {
    if entry.child("Times").is_none() {
        entry.push(times_element(now));
        return;
    }
    if let Some(times) = entry.child_mut("Times") {
        times.set_child_text("LastModificationTime", now);
        times.set_child_text("LastAccessTime", now);
    }
}

/// Records that the entry moved: its `LocationChanged` time, which clients that merge use to
/// tell which move is the newest.
fn touch_location(entry: &mut Element, now: &str) {
    match entry.child_mut("Times") {
        Some(times) => times.set_child_text("LocationChanged", now),
        None => entry.push(times_element(now)),
    }
}

fn string_element(key: &str, value: &str, protected: bool) -> Element {
    let mut element = Element::new("String");
    element.push(Element::leaf("Key", key));
    let mut value = Element::leaf("Value", value);
    if protected {
        value.set_attribute("Protected", "True");
    }
    element.push(value);
    element
}

fn binary_element(name: &str, pool_index: usize) -> Element {
    let mut element = Element::new("Binary");
    element.push(Element::leaf("Key", name));
    element.push(Element::new("Value").with_attribute("Ref", &pool_index.to_string()));
    element
}

/// Puts `child` after the last entry of `group` and before its subgroups, where KeePass
/// clients write entries.
fn insert_before_subgroups(group: &mut Element, child: Element) {
    let position = group
        .children
        .iter()
        .position(|node| matches!(node, Node::Element(element) if element.name == "Group"));
    match position {
        Some(index) => group.children.insert(index, Node::Element(child)),
        None => group.push(child),
    }
}

fn string_key(element: &Element) -> Option<String> {
    (element.name == "String").then(|| element.child_text("Key")).flatten()
}

/// Sets string `field` of `entry`: the first one of that name is replaced in place, and a
/// new one goes after the last string.
fn set_string(entry: &mut Element, field: &NewField, default_protected: bool) {
    let existing = entry
        .elements_mut()
        .find(|element| string_key(element).as_deref() == Some(field.key.as_str()));
    match existing {
        Some(existing) => {
            let was_protected =
                existing.child("Value").is_some_and(|value| value.flag("Protected"));
            let protected = field.protected.unwrap_or(was_protected);
            *existing = string_element(&field.key, &field.value, protected);
        }
        None => {
            let element = string_element(
                &field.key,
                &field.value,
                field.protected.unwrap_or(default_protected),
            );
            let position = entry
                .children
                .iter()
                .rposition(|node| matches!(node, Node::Element(child) if child.name == "String"));
            match position {
                Some(index) => entry.children.insert(index + 1, Node::Element(element)),
                None => entry.push(element),
            }
        }
    }
}

fn remove_string(entry: &mut Element, key: &str) {
    entry.children.retain(
        |node| !matches!(node, Node::Element(child) if string_key(child).as_deref() == Some(key)),
    );
}

fn binary_key(element: &Element) -> Option<String> {
    (element.name == "Binary").then(|| element.child_text("Key")).flatten()
}

fn set_binary(entry: &mut Element, name: &str, pool_index: usize) {
    let element = binary_element(name, pool_index);
    let existing = entry.elements_mut().find(|child| binary_key(child).as_deref() == Some(name));
    match existing {
        Some(existing) => *existing = element,
        None => {
            let position = entry.children.iter().rposition(|node| {
                matches!(node, Node::Element(child) if child.name == "Binary" || child.name == "String")
            });
            match position {
                Some(index) => entry.children.insert(index + 1, Node::Element(element)),
                None => entry.push(element),
            }
        }
    }
}

fn remove_binary(entry: &mut Element, name: &str) {
    entry.children.retain(
        |node| !matches!(node, Node::Element(child) if binary_key(child).as_deref() == Some(name)),
    );
}

#[cfg(test)]
mod tests;
