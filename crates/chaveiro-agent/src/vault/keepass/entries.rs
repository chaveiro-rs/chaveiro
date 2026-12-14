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
//! | `otp`, `TimeOtp-Secret-Base32`, `TOTP Seed`       | the TOTP code, never the seed         |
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

use std::collections::BTreeMap;

use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::secret::SecretBytes;
use chaveiro_core::synced_policy::{is_certificate_setting, policy_setting, ssh_key_policy};
use chaveiro_core::vault_item::{FieldKind, FieldSummary, ItemType, SecretField};
use chaveiro_kdbx::{Database, Entry, Field, KeeAgentLocation};
use chaveiro_ssh::key::{
    UnlockError, inspect_private_key_text, private_key_text_without_passphrase,
};
use chaveiro_totp::Totp;
use zeroize::Zeroizing;

use super::mapping::id_of_uuid;
use super::typed::{
    TYPE_FIELD, TypedKind, card_subtitle, identity_subtitle, is_typed_string, listed_card,
    listed_identity, secret_key, stored_typed_secrets, typed_kind,
};
use crate::vault::{PRIVATE_KEY_REFUSAL, RevealedSecret, VaultError, VaultItem, VaultSshKey};

/// Why an item in the recycle bin is not changed: it is brought back first.
const IN_BIN: &str = "(vault write): expected an item outside the recycle bin | received: an item \
    in it; restore it first";

/// Why an item outside the recycle bin is not restored.
const NOT_IN_BIN: &str = "(vault write): expected an item in the recycle bin | received: an item \
    outside it";

/// Why the content of an SSH key entry is not rewritten: the daemon has no form of it that
/// keeps the key, its settings and its policy together.
const KEY_ENTRY: &str = "(vault write): expected a login or a secure note | received: an SSH key \
    entry, whose content chaveiro does not rewrite; change it with your KeePass client, or \
    remove it and make a new key";

/// The strings every entry has, which are not custom fields.
pub(super) const STANDARD_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

/// The string KeePassXC keeps an `otpauth://` URI in.
pub(super) const OTP_FIELD: &str = "otp";
/// The strings of KeePass 2's own TOTP: the seed, and what differs from six digits every
/// thirty seconds with SHA-1.
const TIME_OTP_PREFIX: &str = "TimeOtp-";
const TIME_OTP_SECRET_BASE32: &str = "TimeOtp-Secret-Base32";
/// The strings of the TOTP plugins older than both: the seed in base32, and
/// `period;digits`.
const LEGACY_TOTP_SEED: &str = "TOTP Seed";
const LEGACY_TOTP_SETTINGS: &str = "TOTP Settings";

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
        /// What the entry's `chaveiro.*` strings allow.
        policy: KeyPolicy,
        /// The entry's `chaveiro.certificate` string.
        certificate: Option<String>,
    },
    /// The settings name a key that cannot be served, and why.
    Unusable {
        /// In `expected | received` words.
        reason: String,
    },
}

/// An opened database and what was worked out of it once, when it was read.
pub(super) struct ReadEntries {
    database: Database,
    /// The index into [`Database::entries`] of each entry, by item id.
    by_id: BTreeMap<String, usize>,
    /// The SSH key of each entry that has KeeAgent settings, by index.
    keys: BTreeMap<usize, EntryKey>,
    /// What the reading found that the log should say: a `chaveiro.*` string that says
    /// nothing, a key that cannot be served.
    notes: Vec<String>,
    /// Why no entry of this file is changed, when the file is one the daemon cannot write
    /// (the editor refused to open it), in `expected | received` words.
    write_refusal: Option<String>,
}

impl std::fmt::Debug for ReadEntries {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadEntries")
            .field("entries", &self.by_id.len())
            .field("keys", &self.keys.len())
            .finish_non_exhaustive()
    }
}

impl ReadEntries {
    /// Works out the items and keys of `database`. `write_refusal` is why the file cannot
    /// be written, when it cannot; every item then says so.
    pub(super) fn new(database: Database, write_refusal: Option<String>) -> Self {
        let mut by_id = BTreeMap::new();
        let mut keys = BTreeMap::new();
        let mut notes = Vec::new();
        for (index, entry) in database.entries().iter().enumerate() {
            // The first of two entries with one UUID keeps it: a second would be reached
            // by no request.
            by_id.entry(item_id(entry)).or_insert(index);
            let Some((key, warnings)) = key_of(entry) else { continue };
            let name = name_of(entry);
            notes.extend(
                warnings.into_iter().map(|warning| format!("(entry \"{name}\"): {warning}")),
            );
            if let EntryKey::Unusable { reason } = &key {
                notes.push(format!("(entry \"{name}\"): {reason}"));
            }
            keys.insert(index, key);
        }
        Self { database, by_id, keys, notes, write_refusal }
    }

    /// What the log should say about the reading.
    pub(super) fn notes(&self) -> &[String] {
        &self.notes
    }

    /// The SSH keys outside the recycle bin, the ones that cannot be served included:
    /// those have no public key, and [`ReadEntries::ssh_key_problems`] says why.
    pub(super) fn ssh_keys(&self) -> Vec<VaultSshKey> {
        self.keyed_entries(false).map(|(entry, key)| ssh_key(entry, key)).collect()
    }

    /// Why each SSH key that cannot be served cannot, by item id.
    pub(super) fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        self.keyed_entries(false)
            .filter_map(|(entry, key)| match key {
                EntryKey::Unusable { reason } => Some((item_id(entry), reason.clone())),
                EntryKey::Usable { .. } => None,
            })
            .collect()
    }

    /// The certificate line of each SSH key that has one, by item id.
    pub(super) fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        self.keyed_entries(false)
            .filter_map(|(entry, key)| match key {
                EntryKey::Usable { certificate: Some(line), .. } => {
                    Some((item_id(entry), line.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// SSH key `item_id` when it is in the recycle bin.
    pub(super) fn trashed_ssh_key(&self, item_id: &str) -> Option<VaultSshKey> {
        let index = *self.by_id.get(item_id)?;
        let entry = self.database.entries().get(index)?;
        let key = self.keys.get(&index)?;
        entry.in_recycle_bin.then(|| ssh_key(entry, key))
    }

    /// The items in the recycle bin (`trashed`) or outside it.
    pub(super) fn items(&self, trashed: bool) -> Vec<VaultItem> {
        self.database
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.in_recycle_bin == trashed)
            .map(|(index, entry)| item(entry, self.keys.get(&index), self.write_refusal.as_deref()))
            .collect()
    }

    /// The type of item `item_id` as the listing gives it, and the entry.
    pub(super) fn typed_entry(&self, item_id: &str) -> Result<(ItemType, &Entry), VaultError> {
        let entry = self.entry(item_id)?;
        let key = self.by_id.get(item_id).and_then(|index| self.keys.get(index));
        Ok((item_type_of(entry, key), entry))
    }

    /// One secret of item `item_id`; see [`crate::vault::VaultAccount::reveal`].
    pub(super) fn reveal(
        &self,
        item_id: &str,
        field: SecretField,
        unix_seconds: u64,
    ) -> Result<Option<RevealedSecret>, VaultError> {
        let entry = self.entry(item_id)?;
        let plain = |value: &str| {
            (!value.is_empty()).then(|| RevealedSecret {
                value: Zeroizing::new(value.to_owned()),
                seconds_remaining: None,
            })
        };
        Ok(match field {
            SecretField::Password => entry.password().and_then(|value| plain(value.expose())),
            SecretField::Notes => entry.notes().and_then(|value| plain(value.expose())),
            SecretField::CustomField(index) => {
                custom_fields(entry).nth(index).and_then(|field| plain(field.value.expose()))
            }
            SecretField::Totp => match totp_of(entry) {
                None => None,
                Some(Err(reason)) => return Err(VaultError::Unavailable(reason)),
                Some(Ok(totp)) => Some(RevealedSecret {
                    value: totp.generate(unix_seconds),
                    seconds_remaining: Some(totp.seconds_remaining(unix_seconds)),
                }),
            },
            SecretField::SshPrivateKey => {
                return Err(VaultError::Unavailable(PRIVATE_KEY_REFUSAL.to_owned()));
            }
            // What a card or an identity holds, from the strings its marker names.
            SecretField::CardNumber
            | SecretField::CardCode
            | SecretField::Ssn
            | SecretField::PassportNumber
            | SecretField::LicenseNumber => typed_kind(entry)
                .and_then(|kind| secret_key(kind, field))
                .and_then(|key| entry.field(key))
                .and_then(|value| plain(value.value.expose())),
            // What the newer kinds hold: no entry is one.
            SecretField::AccountNumber | SecretField::Pin => None,
        })
    }

    /// The private key of SSH key `item_id` as OpenSSH text with no passphrase of its
    /// own, which is what the agent turns into the key it signs with.
    pub(super) fn ssh_private_key(&self, item_id: &str) -> Result<SecretBytes, VaultError> {
        let unavailable = |reason: String| VaultError::Unavailable(reason);
        let entry = self.entry(item_id)?;
        let index = self.by_id.get(item_id).copied().unwrap_or(usize::MAX);
        let name = name_of(entry);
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

    pub(super) fn entry(&self, item_id: &str) -> Result<&Entry, VaultError> {
        self.by_id.get(item_id).and_then(|index| self.database.entries().get(*index)).ok_or_else(
            || {
                VaultError::Unavailable(format!(
                    "(vault item {item_id}): expected an entry of the database | received: none"
                ))
            },
        )
    }

    /// The entries that have a key, in the recycle bin (`trashed`) or outside it.
    fn keyed_entries(&self, trashed: bool) -> impl Iterator<Item = (&Entry, &EntryKey)> {
        self.keys.iter().filter_map(move |(index, key)| {
            let entry = self.database.entries().get(*index)?;
            (entry.in_recycle_bin == trashed).then_some((entry, key))
        })
    }
}

/// The id of an entry as an item: its UUID in 32 lowercase hex digits.
fn item_id(entry: &Entry) -> String {
    id_of_uuid(entry.uuid)
}

fn name_of(entry: &Entry) -> String {
    entry.title().unwrap_or_default().to_owned()
}

/// A string of an entry when it holds something.
fn filled<'a>(entry: &'a Entry, key: &str) -> Option<&'a str> {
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

/// The TOTP generator of an entry, from the strings of whichever client set it up. `None`
/// when the entry has none; the error is in `expected | received` words and never holds
/// the seed.
fn totp_of(entry: &Entry) -> Option<Result<Totp, String>> {
    let parse = |value: &str| {
        Totp::parse(value)
            .map_err(|error| format!("(entry \"{}\" one-time code): {error}", name_of(entry)))
    };
    if let Some(uri) = filled(entry, OTP_FIELD) {
        return Some(parse(uri));
    }
    // The other layouts keep the parts apart: put together as the URI the parser reads.
    let assembled = |seed: &str, digits: &str, period: &str, algorithm: &str| {
        Zeroizing::new(format!(
            "otpauth://totp/entry?secret={seed}&digits={digits}&period={period}&algorithm={algorithm}"
        ))
    };
    if let Some(seed) = filled(entry, TIME_OTP_SECRET_BASE32) {
        let algorithm = match filled(entry, "TimeOtp-Algorithm") {
            None | Some("HMAC-SHA-1") => "SHA1",
            Some("HMAC-SHA-256") => "SHA256",
            Some("HMAC-SHA-512") => "SHA512",
            Some(other) => {
                return Some(Err(format!(
                    "(entry \"{}\" TimeOtp-Algorithm): expected HMAC-SHA-1, HMAC-SHA-256 or \
                     HMAC-SHA-512 | received: {other}",
                    name_of(entry)
                )));
            }
        };
        let digits = filled(entry, "TimeOtp-Length").unwrap_or("6");
        let period = filled(entry, "TimeOtp-Period").unwrap_or("30");
        return Some(parse(&assembled(seed, digits, period, algorithm)));
    }
    if entry.fields.iter().any(|field| field.key.starts_with("TimeOtp-Secret")) {
        return Some(Err(format!(
            "(entry \"{}\" one-time code): expected the seed in TimeOtp-Secret-Base32 | \
             received: another encoding of it",
            name_of(entry)
        )));
    }
    let seed = filled(entry, LEGACY_TOTP_SEED)?;
    let settings = filled(entry, LEGACY_TOTP_SETTINGS).unwrap_or("30;6");
    let numbers = settings.split_once(';').filter(|(period, digits)| {
        let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        is_number(period) && is_number(digits)
    });
    Some(match numbers {
        Some((period, digits)) => parse(&assembled(seed, digits, period, "SHA1")),
        None => Err(format!(
            "(entry \"{}\" TOTP Settings): expected period;digits, such as 30;6 | received: \
             {settings}",
            name_of(entry)
        )),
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
    let public = match inspect_private_key_text(text) {
        Ok((public, _encrypted)) => public,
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
    let strings: Vec<(String, String)> = policy_strings(entry)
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
            policy,
            certificate,
        },
        warnings,
    ))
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

fn ssh_key(entry: &Entry, key: &EntryKey) -> VaultSshKey {
    let (public_key, policy) = match key {
        EntryKey::Usable { public_line, policy, .. } => (Some(public_line.clone()), policy.clone()),
        // Listed without a public key, so the key shows up as a problem with its reason
        // instead of silently missing.
        EntryKey::Unusable { .. } => (None, KeyPolicy::vault_default()),
    };
    VaultSshKey { id: item_id(entry), name: name_of(entry), public_key, policy: Some(policy) }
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
fn item_type_of(entry: &Entry, key: Option<&EntryKey>) -> ItemType {
    if key.is_some() {
        ItemType::SshKey
    } else if let Some(kind) = typed_kind(entry) {
        match kind {
            TypedKind::Card => ItemType::Card,
            TypedKind::Identity => ItemType::Identity,
        }
    } else if filled(entry, "UserName").is_none()
        && filled(entry, "Password").is_none()
        && totp_of(entry).is_none()
        && uris_of(entry).is_empty()
    {
        // Nothing to log in with: what a secure note is.
        ItemType::SecureNote
    } else {
        ItemType::Login
    }
}

/// What the item refuses, by the state of its entry: `(edit, trash, restore)`.
fn refusals_of(
    entry: &Entry,
    item_type: ItemType,
    file: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let owned = |reason: &str| Some(reason.to_owned());
    if let Some(reason) = file {
        return (owned(reason), owned(reason), owned(reason));
    }
    if entry.in_recycle_bin {
        return (owned(IN_BIN), owned(IN_BIN), None);
    }
    let edit = (item_type == ItemType::SshKey).then(|| KEY_ENTRY.to_owned());
    (edit, None, owned(NOT_IN_BIN))
}

fn item(entry: &Entry, key: Option<&EntryKey>, file_refusal: Option<&str>) -> VaultItem {
    let username = filled(entry, "UserName").map(str::to_owned);
    let has_password = filled(entry, "Password").is_some();
    let has_totp = totp_of(entry).is_some();
    let uris = uris_of(entry);
    let item_type = item_type_of(entry, key);
    let (edit_refusal, trash_refusal, restore_refusal) =
        refusals_of(entry, item_type, file_refusal);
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
        edit_refusal,
        trash_refusal,
        restore_refusal,
        card: (kind == Some(TypedKind::Card)).then(|| listed_card(entry)),
        identity: (kind == Some(TypedKind::Identity)).then(|| listed_identity(entry)),
    }
}
