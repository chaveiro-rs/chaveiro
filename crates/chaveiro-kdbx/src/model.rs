// SPDX-License-Identifier: GPL-3.0-or-later

//! What a database holds once it is read: groups, entries and their secrets.
//!
//! Secrets (field values, attachments) live in wiped-on-drop types whose `Debug` prints no
//! contents.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::KdbxError;
use crate::header::Version;
use crate::keeagent::KeeAgentSettings;

/// The name of the attachment KeePassXC and KeeAgent keep SSH agent settings in.
pub const KEEAGENT_SETTINGS_ATTACHMENT: &str = "KeeAgent.settings";

/// A 16-byte KeePass identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Uuid([u8; 16]);

impl Uuid {
    /// Wraps 16 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The 16 bytes as stored in the file.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// True for the all-zero identifier KeePass writes for "none".
    #[must_use]
    pub fn is_nil(&self) -> bool {
        self.0.iter().all(|byte| *byte == 0)
    }
}

impl fmt::Display for Uuid {
    /// The usual `8-4-4-4-12` hex form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({self})")
    }
}

/// Text that is a secret: wiped on drop, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Takes `text` as a secret. For the reader, and for a caller that keeps an entry's
    /// values elsewhere (sealed, say) and puts one back for a single use.
    #[must_use]
    pub fn new(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The text. The caller decides where it may go.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// True for the empty string.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretString(<redacted, {} bytes>)", self.0.len())
    }
}

/// Bytes that are a secret: wiped on drop, never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Takes `bytes` as a secret, as [`SecretString::new`] takes text.
    #[must_use]
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    /// The bytes. The caller decides where they may go.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted, {} bytes>)", self.0.len())
    }
}

/// One string field of an entry: a standard one (`Title`, `UserName`, `Password`, `URL`,
/// `Notes`) or a custom one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The field name.
    pub key: String,
    /// The value, decrypted if the file held it protected.
    pub value: SecretString,
    /// Whether the file marks the value protected (`Protected` or `ProtectInMemory`).
    pub protected: bool,
}

/// A file attached to an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attachment {
    /// The attachment name.
    pub name: String,
    /// The content, decompressed.
    pub data: SecretBytes,
}

/// Timestamps of an entry, in whole seconds since the Unix epoch. A time the file does not
/// state, or states in a form this crate cannot read, is `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Times {
    /// When the entry was created.
    pub creation: Option<i64>,
    /// When the entry was last modified.
    pub last_modification: Option<i64>,
    /// When the entry was last accessed.
    pub last_access: Option<i64>,
    /// When the entry expires, if `expires` is set.
    pub expiry: Option<i64>,
    /// Whether the entry expires at `expiry`.
    pub expires: bool,
}

/// A group (folder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// The group identifier.
    pub uuid: Uuid,
    /// The group name.
    pub name: String,
    /// Names from just below the root group down to and including this group. Empty for the
    /// root group itself.
    pub path: Vec<String>,
    /// Index of the parent in [`Database::groups`]; `None` for the root.
    pub parent: Option<usize>,
    /// Whether this is the recycle bin or lies under it.
    pub in_recycle_bin: bool,
}

/// A password entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The entry identifier.
    pub uuid: Uuid,
    /// Index of the entry's group in [`Database::groups`].
    pub group: usize,
    /// Names of the groups from just below the root down to the entry's group. Empty for an
    /// entry directly in the root group.
    pub group_path: Vec<String>,
    /// Whether the entry lies in the recycle bin group or under it.
    pub in_recycle_bin: bool,
    /// Every string field in document order, standard ones included.
    pub fields: Vec<Field>,
    /// The tags, split at `,` or `;`.
    pub tags: Vec<String>,
    /// The timestamps.
    pub times: Times,
    /// The attachments in document order.
    pub attachments: Vec<Attachment>,
}

impl Entry {
    /// The field named `key`, the first one if the name repeats.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields.iter().find(|field| field.key == key)
    }

    /// The `Title` field.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.field("Title").map(|field| field.value.expose())
    }

    /// The `UserName` field.
    #[must_use]
    pub fn username(&self) -> Option<&str> {
        self.field("UserName").map(|field| field.value.expose())
    }

    /// The `Password` field.
    #[must_use]
    pub fn password(&self) -> Option<&SecretString> {
        self.field("Password").map(|field| &field.value)
    }

    /// The `URL` field.
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.field("URL").map(|field| field.value.expose())
    }

    /// The `Notes` field.
    #[must_use]
    pub fn notes(&self) -> Option<&SecretString> {
        self.field("Notes").map(|field| &field.value)
    }

    /// The attachment named `name`.
    #[must_use]
    pub fn attachment(&self, name: &str) -> Option<&Attachment> {
        self.attachments.iter().find(|attachment| attachment.name == name)
    }

    /// The KeeAgent SSH key settings of this entry, if it has the `KeeAgent.settings`
    /// attachment.
    ///
    /// # Errors
    /// [`KdbxError::Corrupt`] or [`KdbxError::Unsupported`] when the attachment is not valid
    /// settings XML.
    pub fn keeagent_settings(&self) -> Result<Option<KeeAgentSettings>, KdbxError> {
        self.attachment(KEEAGENT_SETTINGS_ATTACHMENT)
            .map(|attachment| KeeAgentSettings::parse(attachment.data.expose()))
            .transpose()
    }
}

/// A database that has been opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Database {
    pub(crate) version: Version,
    pub(crate) name: String,
    pub(crate) recycle_bin_enabled: bool,
    pub(crate) recycle_bin_uuid: Option<Uuid>,
    pub(crate) groups: Vec<Group>,
    pub(crate) entries: Vec<Entry>,
}

impl Database {
    /// The format version the file was written in.
    #[must_use]
    pub fn version(&self) -> Version {
        self.version
    }

    /// The database name (`Meta/DatabaseName`), empty if unset.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the recycle bin is enabled.
    #[must_use]
    pub fn recycle_bin_enabled(&self) -> bool {
        self.recycle_bin_enabled
    }

    /// The recycle bin group's identifier, if the file names a group below the root. A file
    /// naming the root group, or a group it does not have, has no bin.
    #[must_use]
    pub fn recycle_bin_uuid(&self) -> Option<Uuid> {
        self.recycle_bin_uuid
    }

    /// Every group, parents before their children, the root first.
    #[must_use]
    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    /// Every entry in document order, deleted ones (in the recycle bin) included and
    /// history entries excluded.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// The entries of [`Database::entries`], taken out of the database without a copy, for
    /// a reader that keeps them and needs nothing else of it.
    #[must_use]
    pub fn into_entries(self) -> Vec<Entry> {
        self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, value: &str, protected: bool) -> Field {
        Field { key: key.to_owned(), value: SecretString::new(value.to_owned()), protected }
    }

    fn entry() -> Entry {
        Entry {
            uuid: Uuid::default(),
            group: 0,
            group_path: Vec::new(),
            in_recycle_bin: false,
            fields: vec![
                field("Title", "site", false),
                field("UserName", "alice", false),
                field("Password", "hunter2", true),
                field("URL", "https://example.test", false),
                field("Notes", "n", false),
                field("custom", "first", true),
                field("custom", "second", false),
            ],
            tags: Vec::new(),
            times: Times::default(),
            attachments: vec![Attachment {
                name: "a.bin".to_owned(),
                data: SecretBytes::new(Zeroizing::new(vec![1, 2, 3])),
            }],
        }
    }

    #[test]
    fn standard_accessors_read_their_fields_and_the_first_duplicate_wins() {
        let entry = entry();
        assert_eq!(entry.title(), Some("site"));
        assert_eq!(entry.username(), Some("alice"));
        assert_eq!(entry.password().map(SecretString::expose), Some("hunter2"));
        assert_eq!(entry.url(), Some("https://example.test"));
        assert_eq!(entry.notes().map(SecretString::expose), Some("n"));
        assert_eq!(entry.field("custom").map(|f| f.value.expose()), Some("first"));
        assert!(entry.field("missing").is_none());
        assert_eq!(entry.attachment("a.bin").map(|a| a.data.expose()), Some(&[1u8, 2, 3][..]));
        assert!(entry.attachment("b.bin").is_none());
    }

    #[test]
    fn an_entry_without_keeagent_settings_reports_none() {
        assert_eq!(entry().keeagent_settings().unwrap(), None);
    }

    #[test]
    fn secrets_never_appear_in_debug_output() {
        let shown = format!("{:?}", entry());
        for secret in ["hunter2", "second", "[1, 2, 3]"] {
            assert!(!shown.contains(secret), "{secret} leaked in {shown}");
        }
        assert!(shown.contains("SecretString(<redacted, 7 bytes>)"), "{shown}");
        assert!(shown.contains("SecretBytes(<redacted, 3 bytes>)"), "{shown}");
    }

    #[test]
    fn uuid_displays_in_the_usual_groups_and_nil_is_recognised() {
        let uuid = Uuid::from_bytes([
            0x31, 0xc1, 0xf2, 0xe6, 0xbf, 0x71, 0x43, 0x50, 0xbe, 0x58, 0x05, 0x21, 0x6a, 0xfc,
            0x5a, 0xff,
        ]);
        assert_eq!(uuid.to_string(), "31c1f2e6-bf71-4350-be58-05216afc5aff");
        assert_eq!(format!("{uuid:?}"), "Uuid(31c1f2e6-bf71-4350-be58-05216afc5aff)");
        assert!(!uuid.is_nil());
        assert!(Uuid::default().is_nil());
        assert_eq!(uuid.as_bytes()[0], 0x31);
    }

    #[test]
    fn secret_text_and_bytes_report_emptiness_and_length() {
        assert!(SecretString::new(String::new()).is_empty());
        assert!(!SecretString::new("x".to_owned()).is_empty());
        let bytes = SecretBytes::new(Zeroizing::new(vec![1, 2]));
        assert_eq!((bytes.len(), bytes.is_empty()), (2, false));
        assert!(SecretBytes::new(Zeroizing::new(Vec::new())).is_empty());
    }
}
