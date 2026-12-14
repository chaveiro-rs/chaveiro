// SPDX-License-Identifier: GPL-3.0-or-later

//! New databases, and the settings of a database: its key, key derivation, cipher,
//! compression, name, description, recycle bin and history limits.

use super::{Applied, Context, EditError, Editor, times_element, uuid_text};
use crate::crypto::InnerStreamKind;
use crate::error::KdbxError;
use crate::header::{Cipher, Compression, Version};
use crate::kdf::{Kdf, KdfParameters, TransformLimits};
use crate::key::CompositeKey;
use crate::model::Uuid;
use crate::save::Saved;
use crate::tree::Element;

/// The format of a new database: KDBX 4.0, which KeePassXC 2.7 writes for a new database
/// and every KDBX 4 client reads.
const NEW_DATABASE_VERSION: Version = Version { major: 4, minor: 0 };

/// A database to create with [`Editor::create`].
#[derive(Debug, Clone)]
pub struct NewDatabase {
    /// The database name (`Meta/DatabaseName`).
    pub name: String,
    /// The name of the root group.
    pub root_group_name: String,
    /// The root group's identifier, drawn by the caller.
    pub root_group: Uuid,
    /// The outer cipher: AES-256 or ChaCha20 as KeePassXC offers them, or Twofish.
    pub cipher: Cipher,
    /// The key derivation and its cost; [`Kdf::KEEPASSXC_DEFAULT`] unless the caller has
    /// measured the machine.
    pub kdf: Kdf,
    /// Gzip, as KeePassXC sets it, or none.
    pub compression: Compression,
}

impl NewDatabase {
    /// A database called `name` with KeePassXC 2.7's settings: AES-256, Argon2id
    /// ([`Kdf::KEEPASSXC_DEFAULT`]), gzip, and a root group of the same name.
    #[must_use]
    pub fn new(name: impl Into<String>, root_group: Uuid) -> Self {
        let name = name.into();
        Self {
            root_group_name: name.clone(),
            name,
            root_group,
            cipher: Cipher::Aes256Cbc,
            kdf: Kdf::KEEPASSXC_DEFAULT,
            compression: Compression::Gzip,
        }
    }
}

/// What a settings change sets in `Meta`. `None` keeps what the database has.
#[derive(Debug, Clone, Default)]
pub struct SettingsEdit {
    /// The database name.
    pub name: Option<String>,
    /// The database description.
    pub description: Option<String>,
    /// Whether removing moves to the recycle bin (on) or deletes for good (off).
    pub recycle_bin: Option<bool>,
    /// The most history items an entry keeps; negative for no limit.
    pub history_max_items: Option<i64>,
    /// The most bytes an entry's history holds; negative for no limit.
    pub history_max_size: Option<i64>,
}

impl SettingsEdit {
    /// Each setting this edit sets: the `Meta` element, how a conflict names it, the text.
    fn elements(&self) -> Vec<(&'static str, &'static str, String)> {
        let flag = |on: bool| if on { "True" } else { "False" }.to_owned();
        [
            ("DatabaseName", "name", self.name.clone()),
            ("DatabaseDescription", "description", self.description.clone()),
            ("RecycleBinEnabled", "recycle bin", self.recycle_bin.map(flag)),
            ("HistoryMaxItems", "history items", self.history_max_items.map(|n| n.to_string())),
            ("HistoryMaxSize", "history size", self.history_max_size.map(|n| n.to_string())),
        ]
        .into_iter()
        .filter_map(|(element, label, value)| value.map(|value| (element, label, value)))
        .collect()
    }
}

/// The time element KeePass updates with each setting, where it keeps one.
fn changed_element(element: &str) -> Option<&'static str> {
    match element {
        "DatabaseName" => Some("DatabaseNameChanged"),
        "DatabaseDescription" => Some("DatabaseDescriptionChanged"),
        "RecycleBinEnabled" => Some("RecycleBinChanged"),
        _ => None,
    }
}

impl Editor {
    /// A new, empty database: KDBX 4.0, a root group named by the caller, the recycle bin
    /// on (its group is made by the first removal, as KeePassXC does), KeePassXC's history
    /// limits and memory protection. Nothing is drawn here: [`Editor::save`] draws every
    /// seed and key, and `now` stamps the times.
    ///
    /// # Errors
    /// The errors of [`Editor::set_kdf`] for a KDF above `limits` or one the format cannot
    /// name.
    pub fn create(
        new: &NewDatabase,
        now: i64,
        limits: &TransformLimits,
    ) -> Result<Self, KdbxError> {
        let mut editor = Self {
            version: NEW_DATABASE_VERSION,
            cipher: new.cipher,
            compression: new.compression,
            kdf_dictionary: new.kdf.dictionary(limits)?,
            extra_header_fields: Vec::new(),
            inner_stream: InnerStreamKind::ChaCha20,
            pool: Vec::new(),
            root: Element::new("KeePassFile"),
            kdbx4_content_at_open: std::collections::BTreeSet::new(),
        };
        let stamp = editor.stamp(now);
        let nil = uuid_text(Uuid::default());
        let root_uuid = uuid_text(new.root_group);

        let mut meta = Element::new("Meta");
        for (name, text) in [
            ("Generator", "chaveiro"),
            ("DatabaseName", new.name.as_str()),
            ("DatabaseNameChanged", &stamp),
            ("DatabaseDescription", ""),
            ("DatabaseDescriptionChanged", &stamp),
            ("DefaultUserName", ""),
            ("DefaultUserNameChanged", &stamp),
            ("MaintenanceHistoryDays", "365"),
            ("Color", ""),
            ("MasterKeyChanged", &stamp),
            ("MasterKeyChangeRec", "-1"),
            ("MasterKeyChangeForce", "-1"),
        ] {
            meta.push(Element::leaf(name, text));
        }
        let mut protection = Element::new("MemoryProtection");
        for (name, on) in [
            ("ProtectTitle", "False"),
            ("ProtectUserName", "False"),
            ("ProtectPassword", "True"),
            ("ProtectURL", "False"),
            ("ProtectNotes", "False"),
        ] {
            protection.push(Element::leaf(name, on));
        }
        meta.push(protection);
        for (name, text) in [
            ("RecycleBinEnabled", "True"),
            ("RecycleBinUUID", nil.as_str()),
            ("RecycleBinChanged", &stamp),
            ("EntryTemplatesGroup", &nil),
            ("EntryTemplatesGroupChanged", &stamp),
            ("LastSelectedGroup", &root_uuid),
            ("LastTopVisibleGroup", &root_uuid),
            ("HistoryMaxItems", "10"),
            ("HistoryMaxSize", "6291456"),
            ("SettingsChanged", &stamp),
        ] {
            meta.push(Element::leaf(name, text));
        }
        meta.push(Element::new("CustomData"));

        let mut group = Element::new("Group");
        group.push(Element::leaf("UUID", &root_uuid));
        group.push(Element::leaf("Name", &new.root_group_name));
        group.push(Element::leaf("Notes", ""));
        group.push(Element::leaf("IconID", "48"));
        group.push(times_element(&stamp));
        group.push(Element::leaf("IsExpanded", "True"));
        group.push(Element::leaf("DefaultAutoTypeSequence", ""));
        group.push(Element::leaf("EnableAutoType", "null"));
        group.push(Element::leaf("EnableSearching", "null"));
        group.push(Element::leaf("LastTopVisibleEntry", &nil));
        let mut root = Element::new("Root");
        root.push(group);
        root.push(Element::new("DeletedObjects"));
        editor.root.push(meta);
        editor.root.push(root);
        Ok(editor)
    }

    /// The outer cipher a save uses.
    #[must_use]
    pub fn cipher(&self) -> Cipher {
        self.cipher
    }

    /// The compression a save uses.
    #[must_use]
    pub fn compression(&self) -> Compression {
        self.compression
    }

    /// The key derivation a save runs.
    ///
    /// # Errors
    /// [`KdbxError::Corrupt`] when the file's KDF parameters do not read, which an opened
    /// file's never fail to.
    pub fn kdf(&self) -> Result<Kdf, KdbxError> {
        Ok(KdfParameters::from_dictionary(&self.kdf_dictionary)?.public())
    }

    /// Sets the outer cipher of the next save.
    pub fn set_cipher(&mut self, cipher: Cipher) {
        self.cipher = cipher;
    }

    /// Sets the compression of the next save.
    pub fn set_compression(&mut self, compression: Compression) {
        self.compression = compression;
    }

    /// Sets the key derivation of the next save, with a new seed as every save draws.
    ///
    /// # Errors
    /// [`KdbxError::LimitExceeded`] for a cost above `limits`, as opening would refuse it;
    /// [`KdbxError::Unsupported`] for Argon2 in a KDBX 3.1 file, which only KDBX 4 can name,
    /// for an Argon2 version other than 1.0 and 1.3, and for Argon2 memory below 8 KiB per
    /// lane; [`KdbxError::Corrupt`] for no round, pass or lane. The setting is unchanged
    /// then.
    pub fn set_kdf(&mut self, kdf: &Kdf, limits: &TransformLimits) -> Result<(), KdbxError> {
        if self.version.major < 4 && !matches!(kdf, Kdf::AesKdf { .. }) {
            return Err(KdbxError::unsupported(
                "key derivation of a KDBX 3.1 file",
                "AES-KDF",
                "Argon2, which needs KDBX 4; save the file as KDBX 4 in KeePassXC or KeePass 2 \
                 first",
            ));
        }
        self.kdf_dictionary = kdf.dictionary(limits)?;
        Ok(())
    }

    /// Saves under `new_key`, which replaces the master key, and records the change
    /// (`Meta/MasterKeyChanged`) at `now`. The returned key opens only the new file; the old
    /// composite key opens none of what this writes.
    ///
    /// # Errors
    /// The errors of [`Editor::save`]; the document is as it was then.
    pub fn save_with_new_key(
        &mut self,
        new_key: &CompositeKey,
        now: i64,
        limits: &TransformLimits,
        fill_random: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>,
    ) -> Result<Saved, KdbxError> {
        let stamp = self.stamp(now);
        let before = self.root.child("Meta").cloned();
        if let Some(meta) = self.root.child_mut("Meta") {
            meta.set_child_text("MasterKeyChanged", &stamp);
        }
        let saved = self.save(new_key, limits, fill_random);
        if saved.is_err()
            && let (Some(before), Some(meta)) = (before, self.root.child_mut("Meta"))
        {
            *meta = before;
        }
        saved
    }

    pub(super) fn edit_settings(
        &mut self,
        edit: &SettingsEdit,
        context: &Context,
    ) -> Result<Applied, EditError> {
        let stamp = self.stamp(context.now);
        let meta = self.root.child_mut("Meta").ok_or_else(|| {
            EditError::NotFound("(Meta): expected the database metadata | received: none".into())
        })?;
        let mut changed = false;
        for (element, _, value) in edit.elements() {
            let current = meta.child_text(element);
            let same = match element {
                "RecycleBinEnabled" => {
                    current.is_none_or(|text| text.trim().eq_ignore_ascii_case("true"))
                        == (value == "True")
                }
                _ => current.as_deref().map(str::trim) == Some(value.as_str()),
            };
            if same {
                continue;
            }
            meta.set_child_text(element, &value);
            if let Some(time) = changed_element(element) {
                meta.set_child_text(time, &stamp);
            }
            changed = true;
        }
        if !changed {
            return Ok(Applied::Unchanged);
        }
        meta.set_child_text("SettingsChanged", &stamp);
        Ok(Applied::Changed)
    }

    pub(super) fn check_edit_settings_against(
        &self,
        base: &Editor,
        edit: &SettingsEdit,
    ) -> Result<(), EditError> {
        let changed_elsewhere: Vec<&str> = edit
            .elements()
            .into_iter()
            .filter(|(element, _, wanted)| {
                let (was, is) = (base.meta_text(element), self.meta_text(element));
                was != is && is.as_deref() != Some(wanted.as_str())
            })
            .map(|(_, label, _)| label)
            .collect();
        if changed_elsewhere.is_empty() {
            return Ok(());
        }
        Err(EditError::Conflict(format!(
            "(database settings): expected what this change sets to be as it was when the file \
             was read | received: the {} another program changed since; read it again and \
             repeat the change",
            changed_elsewhere.join(", ")
        )))
    }
}
