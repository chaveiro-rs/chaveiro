// SPDX-License-Identifier: GPL-3.0-or-later

//! What the entries of an opened KeePass database are to the daemon: items to list,
//! secrets to show one at a time, and SSH keys to serve.
//!
//! | In the database                                   | Here                                  |
//! |---------------------------------------------------|---------------------------------------|
//! | an entry                                          | an item, its id the entry's UUID      |
//! | the group path                                    | the folder, joined with `/`           |
//! | an entry under the recycle bin                    | an item in the trash                  |
//! | `Title`, `UserName`, `URL`                        | name, user name, URI                  |
//! | `Password`, `Notes`                               | secrets                               |
//! | `otp`, `TimeOtp-*`, `TOTP Seed`, `TOTP Settings`  | the TOTP code, never the seed         |
//! | `chaveiro.type` set to `card` or `identity`       | a card or an identity (see `typed`)   |
//! | any other string                                  | a custom field, hidden when protected |
//! | a `KeeAgent.settings` attachment that allows use  | an SSH key item                       |
//! | `chaveiro.*` strings of such an entry             | the key's policy and certificate      |
//!
//! An SSH key is the attachment its KeeAgent settings name, in OpenSSH format. Its
//! passphrase, when it has one, is the entry's password, as KeePassXC and KeeAgent use it.
//! A key the settings keep in a file outside the database is not served: the database is
//! what is unlocked here, and the path is another machine's as often as not.
//!
//! Attachments other than the key are not shown, and neither is an entry's history.
//!
//! Between two requests the entries are sealed in the session of the read: every
//! attachment, and every string but the ones the listing shows (title, user name,
//! addresses, a card's or an identity's plain strings). The listing itself is worked out
//! once, at the read. A request opens the strings it needs into a copy of the entry, which
//! wipes them when dropped: a `vault get` the one string, a TOTP code the strings of the
//! seed, a signature the key's attachment and the password that may be its passphrase, a
//! write every string of the entry it changes.

use std::collections::BTreeMap;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::seal::{SealError, SealedValue, SealingSession};
use chaveiro_core::secret::SecretBytes;
use chaveiro_core::synced_policy::{is_certificate_setting, policy_setting, ssh_key_policy};
use chaveiro_core::vault_item::{FieldKind, FieldSummary, ItemType, SecretField};
use chaveiro_kdbx::{
    Attachment, Database, Entry, Field, KEEAGENT_SETTINGS_ATTACHMENT, KeeAgentLocation,
    KeeAgentSettings, SecretBytes as KdbxSecretBytes, SecretString,
};
use chaveiro_ssh::key::{
    UnlockError, inspect_private_key_text, private_key_text_without_passphrase,
};
use zeroize::Zeroizing;

use super::entry_totp::{entry_totp, has_totp};
use super::mapping::id_of_uuid;
use super::typed::{
    TYPE_FIELD, TypedKind, card_subtitle, identity_subtitle, is_listed_typed_string,
    is_typed_string, listed_card, listed_identity, secret_key, stored_typed_secrets, typed_kind,
};
use crate::vault::{
    MAX_ATTACHMENT_SIZE, PRIVATE_KEY_REFUSAL, RevealedSecret, VaultError, VaultItem, VaultSshKey,
};

/// Why an item in the recycle bin is not changed: it is brought back first.
const IN_BIN: &str = "(vault write): expected an item outside the recycle bin | received: an item \
    in it; restore it first";

/// Why an item outside the recycle bin is not restored.
const NOT_IN_BIN: &str = "(vault write): expected an item in the recycle bin | received: an item \
    outside it";

/// Why none of the entries that share an id is read. Every request names an entry by its id,
/// and which of them it means would depend on their order, which any program may change.
const SHARED_ID: &str = "expected an id (UUID) no other entry has | received: an id several \
    entries have, or none; duplicate this entry in a KeePass program, which gives the copy an id \
    of its own, and delete the original there";

/// Why the one entry without an id is read and not changed: the file names nothing to change.
const NO_ID: &str = "(vault write): expected an entry with an id (UUID) | received: one without; \
    duplicate it in a KeePass program, which gives the copy an id";

/// The strings every entry has, which are not custom fields.
pub(super) const STANDARD_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

/// The string KeePassXC keeps an `otpauth://` URI in.
pub(super) const OTP_FIELD: &str = "otp";
/// The strings of KeePass 2's own TOTP: the seed, and what differs from six digits every
/// thirty seconds with SHA-1.
pub(super) const TIME_OTP_PREFIX: &str = "TimeOtp-";
pub(super) const TIME_OTP_SECRET_BASE32: &str = "TimeOtp-Secret-Base32";
/// The strings of the TOTP plugins older than both: the seed in base32, and
/// `period;digits`.
pub(super) const LEGACY_TOTP_SEED: &str = "TOTP Seed";
pub(super) const LEGACY_TOTP_SETTINGS: &str = "TOTP Settings";

/// What a move needs to know of an entry's SSH key, read when the entry is listed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct KeyFacts {
    /// The private key has a passphrase of its own: the entry's password is that, and no
    /// secret of its own.
    pub(super) encrypted: bool,
    /// The KeeAgent settings that differ from those a new key entry is written with, by
    /// their KeeAgent names.
    pub(super) settings: Vec<String>,
}

/// The SSH key of one entry, as its KeeAgent settings name it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EntryKey {
    /// A key the agent can serve.
    Usable {
        /// The public key line, without a comment.
        public_line: String,
        /// Its `SHA256:` fingerprint.
        fingerprint: String,
        /// The name of the attachment that holds the private key.
        attachment: String,
        /// What the entry's `chaveiro.*` strings allow. Boxed: it is most of the variant.
        policy: Box<KeyPolicy>,
        /// The entry's `chaveiro.certificate` string.
        certificate: Option<String>,
        /// What a move asks of the key: see [`KeyFacts`].
        facts: KeyFacts,
    },
    /// The settings name a key that cannot be served, and why.
    Unusable {
        /// In `expected | received` words.
        reason: String,
    },
}

/// An entry as the account keeps it between requests: what the listing shows in plain, and
/// every other value sealed.
///
/// `shape` is the entry with each sealed value emptied. A request opens the values it needs
/// into a copy of it ([`HeldEntry::opened`]), which wipes them when dropped.
struct HeldEntry {
    shape: Entry,
    /// The sealed value of each string emptied in `shape`, by its index there; `None` for a
    /// string kept in plain.
    sealed_fields: Vec<Option<SealedValue>>,
    /// The sealed content of each attachment, by its index in `shape`, where it is emptied.
    sealed_attachments: Vec<SealedValue>,
}

/// A value taken out of an entry for the read to seal with all the others. Dropping it
/// wipes it.
enum TakenValue {
    Field(SecretString),
    Attachment(KdbxSecretBytes),
}

impl TakenValue {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Field(value) => value.expose().as_bytes(),
            Self::Attachment(data) => data.expose(),
        }
    }
}

/// An entry whose values to seal were taken out of it, waiting for them sealed: the entry
/// emptied of them, and which of its strings were taken.
struct EmptiedEntry {
    shape: Entry,
    taken_fields: Vec<bool>,
}

impl HeldEntry {
    /// Takes the values of `entry` to seal out of it and onto the end of `taken`: every
    /// string but the empty ones and those the listing shows ([`is_listed_string`]), then
    /// every attachment, in their order in the entry.
    fn take_values(mut entry: Entry, taken: &mut Vec<TakenValue>) -> EmptiedEntry {
        let taken_fields: Vec<bool> = entry
            .fields
            .iter()
            .map(|field| !field.value.is_empty() && !is_listed_string(&entry, &field.key))
            .collect();
        for (field, _) in entry.fields.iter_mut().zip(&taken_fields).filter(|(_, taken)| **taken) {
            let value = std::mem::replace(&mut field.value, SecretString::new(String::new()));
            taken.push(TakenValue::Field(value));
        }
        for attachment in &mut entry.attachments {
            let data = std::mem::replace(
                &mut attachment.data,
                KdbxSecretBytes::new(Zeroizing::new(Vec::new())),
            );
            taken.push(TakenValue::Attachment(data));
        }
        EmptiedEntry { shape: entry, taken_fields }
    }

    /// `emptied` with the sealed form of each value [`HeldEntry::take_values`] took from it,
    /// drawn from `sealed` in the order they were taken.
    fn with_sealed(emptied: EmptiedEntry, sealed: &mut impl Iterator<Item = SealedValue>) -> Self {
        let EmptiedEntry { shape, taken_fields } = emptied;
        let sealed_fields =
            taken_fields.iter().map(|taken| if *taken { sealed.next() } else { None }).collect();
        let sealed_attachments = sealed.take(shape.attachments.len()).collect();
        Self { shape, sealed_fields, sealed_attachments }
    }

    /// A copy of the entry with the strings `field` picks (by index and string) and the
    /// attachments `attachment` picks opened. The others stay empty.
    ///
    /// # Errors
    /// Why a value does not open: the session ended (a lock, the vault's timeout), the
    /// backend failed.
    fn opened(
        &self,
        field: impl Fn(usize, &Field) -> bool,
        attachment: impl Fn(&Attachment) -> bool,
    ) -> Result<Entry, VaultError> {
        let unopened = |error: SealError| {
            VaultError::Unavailable(format!("(entry \"{}\"): {error}", name_of(&self.shape)))
        };
        let mut entry = self.shape.clone();
        for (index, (held, sealed)) in entry.fields.iter_mut().zip(&self.sealed_fields).enumerate()
        {
            let Some(sealed) = sealed.as_ref().filter(|_| field(index, held)) else { continue };
            let opened = sealed.unseal().map_err(unopened)?;
            // Sealed from a string, so it is UTF-8; the error holds no copy of the bytes.
            let text = std::str::from_utf8(opened.expose()).map_err(|_| {
                VaultError::Unavailable(format!(
                    "(entry \"{}\" string {}): expected text | received: other bytes",
                    name_of(&self.shape),
                    held.key
                ))
            })?;
            held.value = SecretString::new(text.to_owned());
        }
        for (held, sealed) in entry.attachments.iter_mut().zip(&self.sealed_attachments) {
            if attachment(held) {
                held.data = KdbxSecretBytes::new(Zeroizing::new(
                    sealed.unseal().map_err(unopened)?.expose().to_vec(),
                ));
            }
        }
        Ok(entry)
    }

    /// Every sealed value of the entry, for a test to check their session.
    #[cfg(test)]
    fn sealed_values(&self) -> impl Iterator<Item = &SealedValue> {
        self.sealed_fields.iter().flatten().chain(&self.sealed_attachments)
    }
}

/// Whether string `key` of `entry` is one the listing shows, and so is kept in plain: the
/// title, the user name, the addresses, the type marker, and the plain strings of a card
/// or an identity. Every other string is sealed, custom fields shown as text included: a
/// person may keep a secret in one, and only `vault get` reads them.
fn is_listed_string(entry: &Entry, key: &str) -> bool {
    matches!(key, "Title" | "UserName" | "URL" | TYPE_FIELD)
        || is_extra_url(key)
        || typed_kind(entry).is_some_and(|kind| is_listed_typed_string(kind, key))
}

/// The entries of an opened database, sealed, and what was worked out of them once, when it
/// was read.
pub(super) struct ReadEntries {
    entries: Vec<HeldEntry>,
    /// The listing of each entry, by index: worked out at the read, because it needs values
    /// that are sealed after it (whether a password is there, a card's last digits).
    listed: Vec<VaultItem>,
    /// The index into `entries` of each entry, by item id. An id several entries have is not
    /// here: each of them is listed as [`unreadable`].
    by_id: BTreeMap<String, usize>,
    /// The SSH key of each entry that has KeeAgent settings, by index.
    keys: BTreeMap<usize, EntryKey>,
    /// What the reading found that the log should say: a `chaveiro.*` string that says
    /// nothing, a key that cannot be served.
    notes: Vec<String>,
    /// How many values are sealed, for the log.
    sealed_count: usize,
}

impl std::fmt::Debug for ReadEntries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadEntries")
            .field("entries", &self.by_id.len())
            .field("keys", &self.keys.len())
            .field("sealed", &self.sealed_count)
            .finish_non_exhaustive()
    }
}

impl ReadEntries {
    /// Works out the items and keys of `database`, then seals its values in `session` and
    /// drops it. `write_refusal` is why the file cannot be written, when it cannot; every
    /// item then says so.
    ///
    /// # Errors
    /// The session's error when a value does not seal.
    pub(super) fn new(
        database: Database,
        write_refusal: Option<&str>,
        session: &SealingSession,
    ) -> Result<Self, SealError> {
        let mut by_id = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut notes = Vec::new();
        // Taken by value: each value is moved out of its entry to be sealed, never copied.
        let read = database.into_entries();
        let mut listed = Vec::with_capacity(read.len());
        let mut emptied = Vec::with_capacity(read.len());
        let mut taken = Vec::new();
        let mut entries_of_id: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &read {
            *entries_of_id.entry(item_id(entry)).or_default() += 1;
        }
        for (index, entry) in read.into_iter().enumerate() {
            let id = item_id(&entry);
            let shares_id = entries_of_id.get(&id).is_some_and(|entries| *entries > 1);
            if !shares_id {
                by_id.insert(id, index);
            }
            let mut key = key_of(&entry);
            if shares_id {
                let reason = SHARED_ID.to_owned();
                match &mut key {
                    Some((key, _)) => *key = EntryKey::Unusable { reason },
                    None => notes.push(format!("(entry \"{}\"): {reason}", name_of(&entry))),
                }
            }
            if let Some((key, warnings)) = key {
                let name = name_of(&entry);
                notes.extend(
                    warnings.into_iter().map(|warning| format!("(entry \"{name}\"): {warning}")),
                );
                if let EntryKey::Unusable { reason } = &key {
                    notes.push(format!("(entry \"{name}\"): {reason}"));
                }
                keys.insert(index, key);
            }
            let refusal = write_refusal.or(entry.uuid.is_nil().then_some(NO_ID));
            let item = item(&entry, keys.get(&index), refusal);
            listed.push(if shares_id { unreadable(item, index) } else { item });
            emptied.push(HeldEntry::take_values(entry, &mut taken));
        }
        // All in one call, so the backend takes the session key out once per batch rather
        // than once per value.
        let plaintexts: Vec<&[u8]> = taken.iter().map(TakenValue::bytes).collect();
        let sealed = session.seal_all(&plaintexts)?;
        drop(plaintexts);
        // Wiped as soon as they are sealed.
        drop(taken);
        let sealed_count = sealed.len();
        // One sealed value for each taken, in the order taken: `seal_all` returns them so.
        let mut sealed = sealed.into_iter();
        let entries =
            emptied.into_iter().map(|entry| HeldEntry::with_sealed(entry, &mut sealed)).collect();
        Ok(Self { entries, listed, by_id, keys, notes, sealed_count })
    }

    /// What the log should say about the reading.
    pub(super) fn notes(&self) -> &[String] {
        &self.notes
    }

    /// How many entries there are, and how many values of theirs are sealed.
    pub(super) fn sealed_counts(&self) -> (usize, usize) {
        (self.entries.len(), self.sealed_count)
    }

    /// Every sealed value, for a test to check their session.
    #[cfg(test)]
    pub(super) fn sealed_values(&self) -> impl Iterator<Item = &SealedValue> {
        self.entries.iter().flat_map(HeldEntry::sealed_values)
    }

    /// What is kept in plain of each entry, for a test to look for secrets in it.
    #[cfg(test)]
    pub(super) fn shapes(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().map(|held| &held.shape)
    }

    /// What the read worked out and keeps in plain beside the entries (the listing, the
    /// keys, the notes for the log), written out for a test to look for secrets in it.
    #[cfg(test)]
    pub(super) fn worked_out(&self) -> String {
        format!("{:?}\n{:?}\n{:?}", self.listed, self.keys, self.notes)
    }

    /// The SSH keys outside the recycle bin, the ones that cannot be served included:
    /// those have no public key, and [`ReadEntries::ssh_key_problems`] says why.
    pub(super) fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.served_keys().map(|(item, key)| ssh_key(item, key)).collect()
    }

    /// The policy [`ReadEntries::ssh_keys`] gives key `item_id`, found by itself.
    pub(super) fn ssh_key_policy(&self, item_id: &str) -> Option<KeyPolicy> {
        let index = *self.by_id.get(item_id)?;
        let entry = &self.entries.get(index)?.shape;
        let key = self.keys.get(&index)?;
        (!entry.in_recycle_bin).then(|| ssh_key(self.listed.get(index)?, key).policy)?
    }

    /// Why each SSH key that cannot be served cannot, by item id.
    pub(super) fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        self.served_keys()
            .filter_map(|(item, key)| match key {
                EntryKey::Unusable { reason } => Some((item.id.clone(), reason.clone())),
                EntryKey::Usable { .. } => None,
            })
            .collect()
    }

    /// The certificate line of each SSH key that has one, by item id.
    pub(super) fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        self.served_keys()
            .filter_map(|(item, key)| match key {
                EntryKey::Usable { certificate: Some(line), .. } => {
                    Some((item.id.clone(), line.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// SSH key `item_id` when it is in the recycle bin.
    pub(super) fn trashed_ssh_key(&self, item_id: &str) -> Option<VaultSshKey> {
        let index = *self.by_id.get(item_id)?;
        let entry = &self.entries.get(index)?.shape;
        let key = self.keys.get(&index)?;
        entry.in_recycle_bin.then(|| Some(ssh_key(self.listed.get(index)?, key)))?
    }

    /// The items in the recycle bin (`trashed`) or outside it.
    pub(super) fn items(&self, trashed: bool) -> Vec<VaultItem> {
        self.entries
            .iter()
            .zip(&self.listed)
            .enumerate()
            .filter(|(_, (held, _))| held.shape.in_recycle_bin == trashed)
            .map(|(index, (held, listed))| VaultItem {
                attachments: self
                    .files(index, held)
                    .filter(|_| listed.unreadable.is_none())
                    .map(|(file, sealed)| chaveiro_proto::VaultAttachment {
                        id: file.name.clone(),
                        name: file.name.clone(),
                        size: u64::try_from(sealed.len()).ok(),
                    })
                    .collect(),
                ..listed.clone()
            })
            .collect()
    }

    /// The attachments of the entry at `index` that are files of their own: the one that
    /// holds a usable SSH key and its `KeeAgent.settings` are the key, which is never
    /// given out.
    fn files<'a>(
        &'a self,
        index: usize,
        held: &'a HeldEntry,
    ) -> impl Iterator<Item = (&'a Attachment, &'a SealedValue)> {
        let key = match self.keys.get(&index) {
            Some(EntryKey::Usable { attachment, .. }) => Some(attachment.as_str()),
            _ => None,
        };
        held.shape.attachments.iter().zip(&held.sealed_attachments).filter(move |(file, _)| {
            Some(file.name.as_str()) != key
                && (key.is_none() || file.name != KEEAGENT_SETTINGS_ATTACHMENT)
        })
    }

    /// The content of the file `name` of item `item_id`.
    pub(super) fn attachment(
        &self,
        item_id: &str,
        name: &str,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let index = self.index(item_id)?;
        let held = self.held(index)?;
        let unavailable = |reason: String| VaultError::Unavailable(reason);
        let (_, sealed) =
            self.files(index, held).find(|(file, _)| file.name == name).ok_or_else(|| {
                unavailable(format!("(attachment): expected one named {name:?} | received: none"))
            })?;
        if sealed.len() > MAX_ATTACHMENT_SIZE {
            return Err(unavailable(format!(
                "(attachment {name:?}): expected a file of at most {MAX_ATTACHMENT_SIZE} bytes \
                 | received: one of {} bytes; save it with a KeePass program",
                sealed.len()
            )));
        }
        let entry = held.opened(|_, _| false, |file| file.name == name)?;
        let file = entry.attachment(name).ok_or_else(|| {
            unavailable(format!("(attachment {name:?}): expected its content | received: none"))
        })?;
        Ok(Zeroizing::new(file.data.expose().to_vec()))
    }

    /// How many other entries, the recycle bin's and the histories' aside, hold a KeePass
    /// field reference that may resolve to item `item_id`, as [`refers_to`] reads them.
    /// Each one's strings, and the item's own, are opened and wiped in turn.
    pub(super) fn references_to(&self, item_id: &str) -> Result<usize, VaultError> {
        let index = self.index(item_id)?;
        let moved = self.held(index)?.opened(|_, _| true, |_| false)?;
        let mut count = 0;
        for (other, held) in self.entries.iter().enumerate() {
            if other == index || held.shape.in_recycle_bin {
                continue;
            }
            let entry = held.opened(|_, _| true, |_| false)?;
            if entry.fields.iter().any(|field| refers_to(field.value.expose(), item_id, &moved)) {
                count += 1;
            }
        }
        Ok(count)
    }

    /// The type of item `item_id` as the listing gives it, and the entry with its strings
    /// opened, for a change to it.
    pub(super) fn typed_entry(&self, item_id: &str) -> Result<(ItemType, Entry), VaultError> {
        let index = self.index(item_id)?;
        let entry = self.held(index)?.opened(|_, _| true, |_| false)?;
        let item_type = self.listed.get(index).map_or(ItemType::Login, |listed| listed.item_type);
        Ok((item_type, entry))
    }

    /// One secret of item `item_id`; see [`crate::vault::VaultAccount::reveal`]. Only the
    /// strings that make it are opened.
    pub(super) fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        let held = self.held(self.index(item_id)?)?;
        let shape = &held.shape;
        let plain = |value: &str| {
            (!value.is_empty()).then(|| RevealedSecret {
                value: Zeroizing::new(value.to_owned()),
                seconds_remaining: None,
            })
        };
        // The one string the field is, by its name.
        let named = |key: &str| held.opened(|_, string| string.key == key, |_| false);
        Ok(match field {
            SecretField::Password => named("Password")?.password().and_then(|v| plain(v.expose())),
            SecretField::Notes => named("Notes")?.notes().and_then(|value| plain(value.expose())),
            SecretField::CustomField(index) => {
                // Numbered as the listing numbers them, which the shape tells: by name.
                let Some(wanted) = custom_fields(shape).nth(index) else { return Ok(None) };
                let position = shape.fields.iter().position(|field| std::ptr::eq(field, wanted));
                let entry = held.opened(|at, _| Some(at) == position, |_| false)?;
                position
                    .and_then(|at| entry.fields.get(at))
                    .and_then(|field| plain(field.value.expose()))
            }
            SecretField::Totp => {
                let entry = held.opened(|_, string| is_totp_field(&string.key), |_| false)?;
                match entry_totp(&entry) {
                    None => None,
                    Some(Err(reason)) => return Err(VaultError::Unavailable(reason)),
                    Some(Ok(totp)) => Some(RevealedSecret {
                        value: totp.generate(unix_seconds),
                        seconds_remaining: Some(totp.seconds_remaining(unix_seconds)),
                    }),
                }
            }
            SecretField::SshPrivateKey => {
                return Err(VaultError::Unavailable(PRIVATE_KEY_REFUSAL.to_owned()));
            }
            // What a card or an identity holds, from the strings its marker names.
            SecretField::CardNumber
            | SecretField::CardCode
            | SecretField::Ssn
            | SecretField::PassportNumber
            | SecretField::LicenseNumber => {
                match typed_kind(shape).and_then(|kind| secret_key(kind, field)) {
                    Some(key) => {
                        named(key)?.field(key).and_then(|value| plain(value.value.expose()))
                    }
                    None => None,
                }
            }
            // What the newer kinds hold: no entry is one.
            SecretField::AccountNumber | SecretField::Pin => None,
        })
    }

    /// The private key of SSH key `item_id` as OpenSSH text with no passphrase of its
    /// own, which is what the agent turns into the key it signs with. Only the attachment
    /// and the password are opened, and wiped once the text is made.
    pub(super) fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let unavailable = |reason: String| VaultError::Unavailable(reason);
        let index = self.index(item_id)?;
        let held = self.held(index)?;
        let name = name_of(&held.shape);
        let attachment = match self.keys.get(&index) {
            Some(EntryKey::Usable { attachment, .. }) => attachment,
            Some(EntryKey::Unusable { reason }) => {
                return Err(unavailable(format!("(entry \"{name}\"): {reason}")));
            }
            None => {
                return Err(unavailable(format!(
                    "(entry \"{name}\"): expected an SSH key | received: an entry without one"
                )));
            }
        };
        let entry =
            held.opened(|_, string| string.key == "Password", |held| held.name == *attachment)?;
        let text = entry
            .attachment(attachment)
            .and_then(|held| std::str::from_utf8(held.data.expose()).ok())
            .ok_or_else(|| {
                unavailable(format!(
                    "(entry \"{name}\"): expected the attachment \"{attachment}\" it listed | \
                     received: none"
                ))
            })?;
        let passphrase = entry.password().map(|value| value.expose()).filter(|it| !it.is_empty());
        private_key_text_without_passphrase(text, passphrase).map_err(|error| match error {
            UnlockError::SecretRequired => unavailable(format!(
                "(entry \"{name}\"): expected the entry's password to be the passphrase of its \
                 key | received: an entry with no password"
            )),
            UnlockError::WrongSecret => unavailable(format!(
                "(entry \"{name}\"): expected the entry's password to be the passphrase of its \
                 key | received: a password that does not open the key"
            )),
            other => unavailable(format!("(entry \"{name}\"): {other}")),
        })
    }

    /// Entry `item_id` with every value opened, attachments included, for a test to read
    /// what a write left.
    #[cfg(test)]
    pub(super) fn entry(&self, item_id: &str) -> Result<Entry, VaultError> {
        self.held(self.index(item_id)?)?.opened(|_, _| true, |_| true)
    }

    /// How many attachments and tags entry `item_id` has, from its shape: nothing is
    /// opened. The attachment that holds a usable SSH key and its `KeeAgent.settings` are
    /// the key, not attachments of their own, and are not counted.
    /// What a move needs to know of the SSH key of item `item_id`; `None` for an entry
    /// whose key the agent does not serve.
    pub(super) fn key_facts(&self, item_id: &str) -> Result<Option<KeyFacts>, VaultError> {
        let index = self.index(item_id)?;
        Ok(match self.keys.get(&index) {
            Some(EntryKey::Usable { facts, .. }) => Some(facts.clone()),
            _ => None,
        })
    }

    pub(super) fn attachments_and_tags(&self, item_id: &str) -> Result<(usize, usize), VaultError> {
        let index = self.index(item_id)?;
        let held = self.held(index)?;
        Ok((self.files(index, held).count(), held.shape.tags.len()))
    }

    /// Where entry `item_id` is among the entries, or why it is not there.
    pub(super) fn index(&self, item_id: &str) -> Result<usize, VaultError> {
        self.by_id.get(item_id).copied().ok_or_else(|| {
            // An id several entries have starts the one each of them is listed under.
            let mut listed = self.listed.iter().filter(|item| item.id.starts_with(item_id));
            let reason = listed
                .find_map(|item| item.unreadable.as_deref())
                .unwrap_or("expected an entry of the database | received: none");
            VaultError::Unavailable(format!("(vault item {item_id}): {reason}"))
        })
    }

    fn held(&self, index: usize) -> Result<&HeldEntry, VaultError> {
        self.entries.get(index).ok_or_else(|| {
            VaultError::Unavailable(format!(
                "(vault item at {index}): expected an entry of the database | received: none"
            ))
        })
    }

    /// The entries outside the recycle bin that have a key, as the list has them.
    fn served_keys(&self) -> impl Iterator<Item = (&VaultItem, &EntryKey)> {
        self.keys.iter().filter_map(|(index, key)| {
            let trashed = self.entries.get(*index)?.shape.in_recycle_bin;
            (!trashed).then_some((self.listed.get(*index)?, key))
        })
    }
}

/// The field references in `text`, `{REF:` up to the next `}`, without the braces, in any
/// case. Compared in place: a string that may be a secret is not copied.
pub(super) fn field_references(text: &str) -> impl Iterator<Item = &[u8]> {
    const START: &[u8] = b"{ref:";
    let bytes = text.as_bytes();
    (0..bytes.len()).filter_map(move |start| {
        let rest = bytes.get(start..)?;
        if !rest.get(..START.len())?.eq_ignore_ascii_case(START) {
            return None;
        }
        let end = rest.iter().position(|&byte| byte == b'}')?;
        rest.get(1..end)
    })
}

/// Whether `text` holds a field reference KeePass would resolve to `moved`, the entry of
/// item id `item_id`. `{REF:<field>@I:<uuid>}` names the entry by its UUID. The other
/// forms search: `@T`, `@U`, `@P`, `@A` and `@N` for text in the title, user name,
/// password, URL or notes, `@O` in any other string, case-insensitively and anywhere in
/// the value, as KeePass does. A search the entry's strings match counts, even when another
/// entry would match first: which one KeePass picks is not worked out. An unknown search
/// field counts too.
pub(super) fn refers_to(text: &str, item_id: &str, moved: &Entry) -> bool {
    field_references(text).any(|reference| {
        let Some((field, search)) = reference_search(reference) else {
            return false;
        };
        let standard = match field {
            b'I' => return search.eq_ignore_ascii_case(item_id.as_bytes()),
            b'T' => "Title",
            b'U' => "UserName",
            b'P' => "Password",
            b'A' => "URL",
            b'N' => "Notes",
            b'O' => {
                return moved.fields.iter().any(|field| {
                    !STANDARD_FIELDS.contains(&field.key.as_str())
                        && contains_ignoring_case(field.value.expose(), search)
                });
            }
            _ => return true,
        };
        moved
            .field(standard)
            .is_some_and(|field| contains_ignoring_case(field.value.expose(), search))
    })
}

/// The field a reference searches by, upper-cased, and the text it searches for:
/// `P` and `x` of `REF:U@P:x`. `None` for a reference KeePass would not read.
fn reference_search(reference: &[u8]) -> Option<(u8, &[u8])> {
    let rest = reference.get(b"REF:".len()..)?;
    let at = rest.iter().position(|&byte| byte == b'@')?;
    let field = rest.get(at + 1)?.to_ascii_uppercase();
    (*rest.get(at + 2)? == b':').then_some(())?;
    Some((field, rest.get(at + 3..)?))
}

/// Whether `value` holds `search` anywhere, in any case. Both may be secrets: the
/// lower-cased copies are wiped when dropped.
fn contains_ignoring_case(value: &str, search: &[u8]) -> bool {
    let Ok(search) = std::str::from_utf8(search) else {
        return false;
    };
    let value = Zeroizing::new(value.to_lowercase());
    let search = Zeroizing::new(search.to_lowercase());
    value.contains(search.as_str())
}

/// The id of an entry as an item: its UUID in 32 lowercase hex digits.
fn item_id(entry: &Entry) -> String {
    id_of_uuid(entry.uuid)
}

pub(super) fn name_of(entry: &Entry) -> String {
    entry.title().unwrap_or_default().to_owned()
}

/// A string of an entry when it holds something.
pub(super) fn filled<'a>(entry: &'a Entry, key: &str) -> Option<&'a str> {
    entry.field(key).map(|field| field.value.expose()).filter(|value| !value.is_empty())
}

/// Whether a string is part of an entry's TOTP: the seed must never leave as a field.
pub(super) fn is_totp_field(key: &str) -> bool {
    key == OTP_FIELD
        || key.starts_with(TIME_OTP_PREFIX)
        || key == LEGACY_TOTP_SEED
        || key == LEGACY_TOTP_SETTINGS
}

/// Whether a string holds one of the addresses after the first: KeePassXC keeps them in
/// strings of this name, which are the item's URIs and not custom fields.
pub(super) fn is_extra_url(key: &str) -> bool {
    key.starts_with("KP2A_URL")
}

/// The custom fields of an entry, in the order [`SecretField::CustomField`] numbers them.
pub(super) fn custom_fields(entry: &Entry) -> impl Iterator<Item = &Field> {
    entry.fields.iter().filter(|field| {
        !STANDARD_FIELDS.contains(&field.key.as_str())
            && !is_totp_field(&field.key)
            && !is_extra_url(&field.key)
            // The marker is never a custom field, even with a value it does not take, so an
            // edit neither shows nor removes it.
            && field.key != TYPE_FIELD
            && !is_typed_string(entry, &field.key)
    })
}

/// The strings of a key entry its policy is read from: every custom string, the type
/// marker too. A key entry takes no marker, so one there is an unknown `chaveiro.*`
/// setting, and the policy is the strict one.
fn policy_strings(entry: &Entry) -> impl Iterator<Item = &Field> {
    entry.fields.iter().filter(|field| {
        !STANDARD_FIELDS.contains(&field.key.as_str())
            && !is_totp_field(&field.key)
            && !is_extra_url(&field.key)
    })
}

/// The SSH key of `entry` and what its policy strings warn about, when its KeeAgent
/// settings allow the key to be used. `None` for an entry that is not an SSH key.
fn key_of(entry: &Entry) -> Option<(EntryKey, Vec<String>)> {
    let unusable = |reason: String| Some((EntryKey::Unusable { reason }, Vec::new()));
    let settings = match entry.keeagent_settings() {
        Ok(None) => return None,
        Ok(Some(settings)) => settings,
        Err(error) => return unusable(error.to_string()),
    };
    // What the client's "allow the agent to use this key" box says: unticked, the entry
    // only stores the key.
    if !settings.allow_use {
        return None;
    }
    let customized = customized_keeagent_settings(&settings);
    let attachment = match settings.location {
        Some(KeeAgentLocation::Attachment { name }) => name,
        Some(KeeAgentLocation::File { path }) => {
            return unusable(format!(
                "(KeeAgent settings): expected the private key as an attachment of the entry | \
                 received: the file {path:?} outside the database; attach the key to the entry"
            ));
        }
        None => {
            return unusable(
                "(KeeAgent settings): expected the name of the attachment that holds the private \
                 key | received: none"
                    .to_owned(),
            );
        }
    };
    let Some(held) = entry.attachment(&attachment) else {
        return unusable(format!(
            "(KeeAgent settings): expected an attachment named \"{attachment}\" | received: none"
        ));
    };
    let Ok(text) = std::str::from_utf8(held.data.expose()) else {
        return unusable(format!(
            "(attachment \"{attachment}\"): expected an OpenSSH private key | received: {} bytes \
             that are not text",
            held.data.len()
        ));
    };
    let (public, encrypted) = match inspect_private_key_text(text) {
        Ok(inspected) => inspected,
        Err(error) => {
            return unusable(match other_key_format(text) {
                Some(format) => format!(
                    "(attachment \"{attachment}\"): expected an OpenSSH private key (BEGIN \
                     OPENSSH PRIVATE KEY) | received: {format}"
                ),
                None => format!("(attachment \"{attachment}\"): {error}"),
            });
        }
    };
    let public_line = match public.authorized_keys_line("") {
        Ok(line) => line,
        Err(error) => return unusable(format!("(attachment \"{attachment}\"): {error}")),
    };
    // Only the `chaveiro.*` strings, which are all the policy reads: a copy of any other
    // custom string, a hidden one included, would stay in memory nobody wipes.
    let strings: Vec<(String, String)> = policy_strings(entry)
        .filter(|field| policy_setting(&field.key).is_some())
        .map(|field| (field.key.clone(), field.value.expose().to_owned()))
        .collect();
    let (policy, warnings) = ssh_key_policy(&strings);
    let certificate = strings
        .iter()
        .find(|(name, _)| policy_setting(name).is_some_and(is_certificate_setting))
        .map(|(_, line)| line.trim().to_owned())
        .filter(|line| !line.is_empty());
    Some((
        EntryKey::Usable {
            public_line,
            fingerprint: public.fingerprint,
            attachment,
            policy: Box::new(policy),
            certificate,
            facts: KeyFacts { encrypted, settings: customized },
        },
        warnings,
    ))
}

/// The KeeAgent settings of `settings` that differ from those a new key entry is written
/// with (see `mapping::keeagent_settings`), by their KeeAgent names. A move writes those
/// fixed settings, so it would drop each of these.
fn customized_keeagent_settings(settings: &KeeAgentSettings) -> Vec<String> {
    let mut customized: Vec<String> = Vec::new();
    if settings.add_at_database_open {
        customized.push("AddAtDatabaseOpen".to_owned());
    }
    if settings.remove_at_database_close {
        customized.push("RemoveAtDatabaseClose".to_owned());
    }
    if settings.use_confirm_constraint {
        customized.push("UseConfirmConstraintWhenAdding".to_owned());
    }
    if settings.use_lifetime_constraint {
        customized.push("UseLifetimeConstraintWhenAdding".to_owned());
    }
    // A destination constraint limits where the key may be used: dropped, the key would
    // be usable anywhere.
    if settings.use_destination_constraint {
        customized.push("UseDestinationConstraintWhenAdding".to_owned());
    }
    if settings.destination_constraints > 0 {
        customized.push("DestinationConstraints".to_owned());
    }
    if settings.save_attachment_to_temp_file {
        customized.push("Location/SaveAttachmentToTempFile".to_owned());
    }
    customized.extend(settings.unread.iter().cloned());
    customized
}

/// What a private key that is not in OpenSSH format is, and how to make it one, when the
/// text says.
fn other_key_format(text: &str) -> Option<&'static str> {
    let text = text.trim_start();
    if text.starts_with("PuTTY-User-Key-File") {
        Some("a PuTTY key; export it from PuTTYgen as an OpenSSH key (new format)")
    } else if text.starts_with("-----BEGIN ") {
        Some("a PEM key in an older format; rewrite the file with `ssh-keygen -p -f <file>`")
    } else {
        None
    }
}

fn ssh_key(item: &VaultItem, key: &EntryKey) -> VaultSshKey {
    let (public_key, policy) = match key {
        EntryKey::Usable { public_line, policy, .. } => {
            (Some(public_line.clone()), (**policy).clone())
        }
        // Listed without a public key, so the key shows up as a problem with its reason
        // instead of silently missing.
        EntryKey::Unusable { .. } => (None, KeyPolicy::vault_default()),
    };
    VaultSshKey { id: item.id.clone(), name: item.name.clone(), public_key, policy: Some(policy) }
}

/// The addresses of an entry: `URL`, then the strings KeePassXC keeps the others in.
fn uris_of(entry: &Entry) -> Vec<String> {
    filled(entry, "URL")
        .into_iter()
        .chain(
            entry
                .fields
                .iter()
                .filter(|field| is_extra_url(&field.key))
                .map(|field| field.value.expose())
                .filter(|value| !value.is_empty()),
        )
        .map(str::to_owned)
        .collect()
}

/// The type of item `entry` is: an SSH key when its KeeAgent settings say so, a card or an
/// identity when its marker says so, a secure note when it has nothing to log in with, a
/// login otherwise.
fn item_type_of(entry: &Entry, key: Option<&EntryKey>, has_totp: bool) -> ItemType {
    if key.is_some() {
        ItemType::SshKey
    } else if let Some(kind) = typed_kind(entry) {
        match kind {
            TypedKind::Card => ItemType::Card,
            TypedKind::Identity => ItemType::Identity,
        }
    } else if filled(entry, "UserName").is_none()
        && filled(entry, "Password").is_none()
        && !has_totp
        && uris_of(entry).is_empty()
    {
        // Nothing to log in with: what a secure note is.
        ItemType::SecureNote
    } else {
        ItemType::Login
    }
}

/// What the item refuses, by the state of its entry: `(edit, trash, restore)`. An SSH key
/// entry is edited as any other: the edit sets strings only, so its key and KeeAgent
/// settings stay as they are.
fn refusals_of(
    entry: &Entry,
    file: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let owned = |reason: &str| Some(reason.to_owned());
    if let Some(reason) = file {
        return (owned(reason), owned(reason), owned(reason));
    }
    if entry.in_recycle_bin {
        return (owned(IN_BIN), owned(IN_BIN), None);
    }
    (None, None, owned(NOT_IN_BIN))
}

/// How the list shows `item`, the entry at `index`, whose id others have: by name, with the
/// reason. Its listed id is one no request finds an entry by, and it names no user, address
/// or secret, so nothing is filled, copied or released from it.
fn unreadable(item: VaultItem, index: usize) -> VaultItem {
    let reason = Some(SHARED_ID.to_owned());
    VaultItem {
        id: format!("{}-{index}", item.id),
        subtitle: None,
        username: None,
        uris: Vec::new(),
        custom_fields: Vec::new(),
        stored_secrets: Vec::new(),
        card: None,
        identity: None,
        edit_refusal: reason.clone(),
        trash_refusal: reason.clone(),
        restore_refusal: reason.clone(),
        unreadable: reason,
        ..item
    }
}

fn item(entry: &Entry, key: Option<&EntryKey>, file_refusal: Option<&str>) -> VaultItem {
    let username = filled(entry, "UserName").map(str::to_owned);
    let has_password = filled(entry, "Password").is_some();
    let has_totp = has_totp(entry);
    let uris = uris_of(entry);
    let item_type = item_type_of(entry, key, has_totp);
    let (edit_refusal, trash_refusal, restore_refusal) = refusals_of(entry, file_refusal);
    let mut stored_secrets = Vec::new();
    if has_password {
        stored_secrets.push(SecretField::Password);
    }
    if has_totp {
        stored_secrets.push(SecretField::Totp);
    }
    if filled(entry, "Notes").is_some() {
        stored_secrets.push(SecretField::Notes);
    }
    if matches!(key, Some(EntryKey::Usable { .. })) {
        stored_secrets.push(SecretField::SshPrivateKey);
    }
    let kind = typed_kind(entry).filter(|_| key.is_none());
    if let Some(kind) = kind {
        stored_secrets.extend(stored_typed_secrets(entry, kind));
    }
    let mut custom = Vec::new();
    for (index, field) in custom_fields(entry).enumerate() {
        if !field.value.is_empty() {
            stored_secrets.push(SecretField::CustomField(index));
        }
        custom.push(FieldSummary {
            name: field.key.clone(),
            kind: if field.protected { FieldKind::Hidden } else { FieldKind::Text },
        });
    }
    let (public_key, fingerprint) = match key {
        Some(EntryKey::Usable { public_line, fingerprint, .. }) => {
            (Some(public_line.clone()), Some(fingerprint.clone()))
        }
        _ => (None, None),
    };
    VaultItem {
        uri_matches: Vec::new(),
        id: item_id(entry),
        name: name_of(entry),
        item_type,
        subtitle: match item_type {
            ItemType::Card => card_subtitle(entry),
            ItemType::Identity => identity_subtitle(entry),
            _ => username.clone(),
        },
        username: username.filter(|_| item_type == ItemType::Login),
        uris,
        public_key,
        fingerprint,
        custom_fields: custom,
        favorite: false,
        folder: (!entry.group_path.is_empty()).then(|| entry.group_path.join("/")),
        stored_secrets,
        organization_id: None,
        organization: None,
        edit_refusal,
        trash_refusal,
        restore_refusal,
        card: (kind == Some(TypedKind::Card)).then(|| listed_card(entry)),
        identity: (kind == Some(TypedKind::Identity)).then(|| listed_identity(entry)),
        reprompt: false,
        password_hidden: false,
        unreadable: None,
        attachments: Vec::new(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "tests")]
mod tests {
    use chaveiro_kdbx::{Times, Uuid};

    use crate::test_support::freed_memory::unwiped_copies_freed;

    use super::*;

    fn string(key: &str, value: &str) -> Field {
        Field { key: key.to_owned(), value: SecretString::new(value.to_owned()), protected: false }
    }

    /// An entry of `strings`, with one attachment.
    fn entry_of(strings: &[(&str, &str)]) -> Entry {
        Entry {
            uuid: Uuid::from_bytes([3; 16]),
            group: 0,
            group_path: Vec::new(),
            in_recycle_bin: false,
            fields: strings.iter().map(|(key, value)| string(key, value)).collect(),
            tags: Vec::new(),
            times: Times::default(),
            attachments: vec![Attachment {
                name: "id_key".to_owned(),
                data: KdbxSecretBytes::new(Zeroizing::new(b"key text".to_vec())),
            }],
        }
    }

    fn values(entry: &Entry) -> Vec<(&str, &str)> {
        entry.fields.iter().map(|field| (field.key.as_str(), field.value.expose())).collect()
    }

    /// `entry` held as a read holds it, its values sealed in `session`, and how many were.
    fn held_alone(entry: Entry, session: &SealingSession) -> (HeldEntry, usize) {
        let mut taken = Vec::new();
        let emptied = HeldEntry::take_values(entry, &mut taken);
        let plaintexts: Vec<&[u8]> = taken.iter().map(TakenValue::bytes).collect();
        let sealed = session.seal_all(&plaintexts).unwrap();
        let count = sealed.len();
        (HeldEntry::with_sealed(emptied, &mut sealed.into_iter()), count)
    }

    #[test]
    fn a_field_reference_counts_when_its_uuid_or_its_search_may_resolve_to_the_entry() {
        let moved = entry_of(&[
            ("Title", "GitHub Work"),
            ("UserName", "alice"),
            ("Password", "hunter2"),
            ("URL", "https://github.com"),
            ("Notes", ""),
            ("PIN", "4321"),
        ]);
        let id = "03030303030303030303030303030303";
        let cases = [
            ("{REF:P@I:03030303030303030303030303030303}", true),
            ("{ref:p@i:03030303030303030303030303030303}", true),
            ("{REF:P@I:04040404040404040404040404040404}", false),
            ("{REF:P@T:github}", true),
            ("{REF:U@T:Work}", true),
            ("{REF:P@T:gitlab}", false),
            ("{REF:P@U:ALICE}", true),
            ("{REF:T@P:unter}", true),
            ("{REF:P@A:github.com}", true),
            ("{REF:P@N:anything}", false),
            ("{REF:P@O:432}", true),
            ("{REF:P@O:alice}", false),
            ("{REF:P@Z:anything}", true),
            ("{REF:P}", false),
            ("before {REF:P@T:nothing} and {REF:P@U:alice} after", true),
            ("no reference", false),
        ];
        for (text, expected) in cases {
            assert_eq!(
                refers_to(text, id, &moved),
                expected,
                "(field reference {text:?} against the moved entry): expected resolves = {expected}"
            );
        }
    }

    #[test]
    fn the_values_of_several_entries_go_back_to_the_entry_they_came_from() {
        let first = entry_of(&[("Title", "one"), ("Password", "first's"), ("Notes", "")]);
        let mut second = entry_of(&[("Title", "two"), ("Notes", "second's"), ("Password", "")]);
        second.attachments[0].data = KdbxSecretBytes::new(Zeroizing::new(b"second key".to_vec()));
        let session = SealingSession::start().unwrap();
        let mut taken = Vec::new();
        let emptied = [first, second].map(|entry| HeldEntry::take_values(entry, &mut taken));
        assert_eq!(taken.len(), 4, "(values taken): expected a string and an attachment each");
        let plaintexts: Vec<&[u8]> = taken.iter().map(TakenValue::bytes).collect();
        let mut sealed = session.seal_all(&plaintexts).unwrap().into_iter();
        let [first, second] = emptied.map(|entry| HeldEntry::with_sealed(entry, &mut sealed));
        assert!(sealed.next().is_none(), "(sealed values): expected each given to an entry");

        let opened = |held: &HeldEntry| held.opened(|_, _| true, |_| true).unwrap();
        let (first, second) = (opened(&first), opened(&second));
        assert_eq!(values(&first), [("Title", "one"), ("Password", "first's"), ("Notes", "")]);
        assert_eq!(first.attachments[0].data.expose(), b"key text");
        assert_eq!(values(&second), [("Title", "two"), ("Notes", "second's"), ("Password", "")]);
        assert_eq!(second.attachments[0].data.expose(), b"second key");
    }

    #[test]
    fn what_the_listing_shows_stays_plain_and_every_other_value_is_sealed() {
        let entry = entry_of(&[
            ("Title", "site"),
            ("UserName", "ana"),
            ("Password", "hunter2"),
            ("URL", "https://one.example"),
            ("KP2A_URL_1", "https://two.example"),
            ("Notes", "a note"),
            ("Account", "shown as text"),
            ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
            ("Empty", ""),
        ]);
        let session = SealingSession::start().unwrap();
        let (held, count) = held_alone(entry, &session);

        assert_eq!(
            values(&held.shape),
            [
                ("Title", "site"),
                ("UserName", "ana"),
                ("Password", ""),
                ("URL", "https://one.example"),
                ("KP2A_URL_1", "https://two.example"),
                ("Notes", ""),
                ("Account", ""),
                ("otp", ""),
                ("Empty", ""),
            ],
            "(shape): expected the listing's strings only"
        );
        assert!(held.shape.attachments[0].data.is_empty(), "(attachment): expected it emptied");
        // Password, notes, the custom string, the seed, and the attachment.
        assert_eq!(count, 5, "(values sealed): expected 5 | received: {count}");
        assert!(held.sealed_values().all(|sealed| sealed.session_id() == session.id()));
    }

    #[test]
    fn a_request_opens_only_the_values_it_names() {
        let entry = entry_of(&[("Title", "site"), ("Password", "hunter2"), ("Notes", "a note")]);
        let session = SealingSession::start().unwrap();
        let (held, _) = held_alone(entry, &session);

        let password = held.opened(|_, string| string.key == "Password", |_| false).unwrap();
        assert_eq!(values(&password), [("Title", "site"), ("Password", "hunter2"), ("Notes", "")]);
        assert!(password.attachments[0].data.is_empty(), "(attachment): expected it closed");

        let key = held.opened(|_, _| false, |attachment| attachment.name == "id_key").unwrap();
        assert_eq!(key.attachments[0].data.expose(), b"key text");
        assert_eq!(key.password().map(SecretString::expose), Some(""));

        drop(session);
        let error = held.opened(|_, _| true, |_| true).unwrap_err();
        assert!(
            error.to_string().contains("expected its sealing session"),
            "(entry after its session ended): expected the session named | received: {error}"
        );
    }

    #[test]
    fn a_card_keeps_its_plain_strings_in_plain_and_its_number_and_code_sealed() {
        let card = entry_of(&[
            ("Title", "Visa"),
            (TYPE_FIELD, "card"),
            ("Cardholder", "Ana"),
            ("Brand", "Visa"),
            ("Card number", "4111111111111111"),
            ("Expiry month", "12"),
            ("Security code", "123"),
        ]);
        let listed: Vec<&str> = card
            .fields
            .iter()
            .filter(|field| is_listed_string(&card, &field.key))
            .map(|field| field.key.as_str())
            .collect();
        assert_eq!(listed, ["Title", TYPE_FIELD, "Cardholder", "Brand", "Expiry month"]);
        // Without the marker the same names are custom strings, sealed.
        let login = entry_of(&[("Cardholder", "Ana")]);
        assert!(!is_listed_string(&login, "Cardholder"));
    }

    const CARD_NUMBER: &str = "4111111111111111";
    const SSN: &str = "078-05-1120";
    const PASSPORT: &str = "X12345678Q";
    const LICENCE: &str = "D-1234-5678-90";

    fn card_and_identity() -> [(Entry, &'static [&'static str]); 2] {
        let card = entry_of(&[
            ("Title", "Visa"),
            (TYPE_FIELD, "card"),
            ("Brand", "Visa"),
            ("Card number", CARD_NUMBER),
            ("Security code", "8813"),
        ]);
        let identity = entry_of(&[
            ("Title", "Ana"),
            (TYPE_FIELD, "identity"),
            ("First name", "Ana"),
            ("Social security number", SSN),
            ("Passport number", PASSPORT),
            ("License number", LICENCE),
        ]);
        [(card, &[CARD_NUMBER]), (identity, &[SSN, PASSPORT, LICENCE])]
    }

    #[test]
    fn an_entry_has_a_totp_exactly_when_one_is_read_from_it() {
        let seed = "JBSWY3DPEHPK3PXP";
        let uri = format!("otpauth://totp/x?secret={seed}");
        let keeotp = format!("key={seed}&size=8");
        let layouts: [&[(&str, &str)]; 17] = [
            &[("otp", &uri)],
            &[("otp", "")],
            &[("otp", &keeotp)],
            &[("otp", "key=&size=8")],
            &[("TOTP Settings", &uri)],
            &[("TOTP Settings", &keeotp)],
            &[("TOTP Settings", "30;6")],
            &[("TOTP Settings", ""), ("TOTP Seed", seed)],
            &[("TOTP Settings", "30;8"), ("TOTP Seed", seed), ("otp", &uri)],
            &[("TOTP Settings", "30;6"), ("otp", &uri)],
            &[("TimeOtp-Secret-Base32", seed)],
            &[("TimeOtp-Secret-Base32", seed), ("TimeOtp-Algorithm", "MD5")],
            &[("TimeOtp-Secret-Hex", "48656c6c6f")],
            &[("TimeOtp-Secret-Base32", "")],
            &[("TOTP Seed", seed), ("TOTP Settings", "30;S")],
            &[("TOTP Seed", "")],
            &[("TOTP Settings", "30;6"), ("TimeOtp-Length", "8")],
        ];
        for strings in layouts {
            let entry = entry_of(strings);
            assert_eq!(
                has_totp(&entry),
                entry_totp(&entry).is_some(),
                "(strings {strings:?}): expected has_totp to match whether a TOTP is read"
            );
        }
    }

    #[test]
    fn listing_a_card_or_an_identity_leaves_no_unwiped_copy_of_its_numbers() {
        for (entry, numbers) in card_and_identity() {
            let listed = item(&entry, None, None);
            assert!(
                matches!(listed.item_type, ItemType::Card | ItemType::Identity),
                "(entry {}): expected a card or an identity | received: {:?}",
                name_of(&entry),
                listed.item_type
            );
            for number in numbers {
                let freed = unwiped_copies_freed(number.as_bytes(), || {
                    drop(item(&entry, None, None));
                });
                assert_eq!(
                    freed,
                    0,
                    "(listing of {}): expected no freed copy of {number} that was not wiped | \
                     received: {freed}",
                    name_of(&entry)
                );
            }
        }
    }

    /// An SSH key entry whose KeeAgent settings name its key, the fixture `id_ed25519`, and
    /// which holds `strings` beside it.
    fn key_entry_of(strings: &[(&str, &str)]) -> Entry {
        let fixtures =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
        let key = std::fs::read(fixtures.join("id_ed25519")).unwrap();
        let settings = "<?xml version=\"1.0\" encoding=\"utf-8\"?><EntrySettings>\
             <AllowUseOfSshKey>true</AllowUseOfSshKey><Location>\
             <SelectedType>attachment</SelectedType><AttachmentName>id_key</AttachmentName>\
             </Location></EntrySettings>";
        let mut entry = entry_of(strings);
        entry.attachments = vec![
            Attachment {
                name: "id_key".to_owned(),
                data: KdbxSecretBytes::new(Zeroizing::new(key)),
            },
            Attachment {
                name: "KeeAgent.settings".to_owned(),
                data: KdbxSecretBytes::new(Zeroizing::new(settings.as_bytes().to_vec())),
            },
        ];
        entry
    }

    #[test]
    fn reading_a_key_entry_policy_leaves_no_unwiped_copy_of_its_other_strings() {
        let token = "a-hidden-api-token-0123456789";
        let entry = key_entry_of(&[
            ("Title", "deploy key"),
            ("API token", token),
            ("chaveiro.gate", "none"),
        ]);
        let (key, warnings) = key_of(&entry).unwrap();
        assert!(
            matches!(&key, EntryKey::Usable { policy, .. } if policy.gate == chaveiro_core::policy::Gate::None),
            "(key entry with chaveiro.gate none): expected a usable key with gate none | \
             received: {key:?}, warnings {warnings:?}"
        );
        let freed = unwiped_copies_freed(token.as_bytes(), || drop(key_of(&entry)));
        assert_eq!(
            freed, 0,
            "(policy read of a key entry): expected no freed copy of its custom string that \
             was not wiped | received: {freed}"
        );
    }

    #[test]
    fn keeagent_settings_a_new_key_entry_lacks_are_each_named() {
        let written = "<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey>\
            <Location><SelectedType>attachment</SelectedType>\
            <AttachmentName>id_ed25519</AttachmentName></Location></EntrySettings>";
        let plain = KeeAgentSettings::parse(written.as_bytes()).unwrap();
        assert!(customized_keeagent_settings(&plain).is_empty(), "(a new entry's settings)");
        let constrained = written.replace(
            "<Location>",
            "<UseDestinationConstraintWhenAdding>true</UseDestinationConstraintWhenAdding>\
             <DestinationConstraints><Constraint><ToHost>git.example</ToHost></Constraint>\
             </DestinationConstraints><Newer>1</Newer><Location>\
             <SaveAttachmentToTempFile>true</SaveAttachmentToTempFile>",
        );
        let settings = KeeAgentSettings::parse(constrained.as_bytes()).unwrap();
        assert_eq!(
            customized_keeagent_settings(&settings),
            [
                "UseDestinationConstraintWhenAdding",
                "DestinationConstraints",
                "Location/SaveAttachmentToTempFile",
                "Newer",
            ],
            "(a key limited to one host, saved to a temp file, with a newer setting)"
        );
    }
}
