// SPDX-License-Identifier: GPL-3.0-or-later

//! [`FixtureDaemon`]: a daemon made of JSON files, for `chaveiro-gui --fixture <dir>`.
//!
//! It answers the control requests the window sends from canned data and keeps the state
//! a session changes (a lock, an unlock, a sync) in memory, and tells subscriptions about
//! each change with the events the daemon sends. Nothing is written back. The
//! directories under `fixtures/` in this crate are the scenarios: a vault of some forty
//! items, a locked and a logged-out one, a failing sync, an absent agent, and five
//! thousand items for performance. The `keepass` scenarios are a database file the agent
//! writes to: it has no account, so the daemon refuses a login and a logout with
//! `not-allowed`, as the agent does for a source that lacks them. `keepass-read-only` is
//! the same file as an older agent reports it, which refuses every write too.
//!
//! A scenario directory holds `fixture.json` ([`Scenario`]) and any of these files; a
//! file it lacks is read from the directory its `base` names:
//!
//! | File | Holds |
//! | --- | --- |
//! | `status.json` | the answer to `status`, the vault included |
//! | `ssh-keys.json` | the answer to `ssh-keys` |
//! | `items.json` | the answer to `vault-items` |
//! | `secrets.json` | made-up field values by item id: `{"<id>": {"password": "..."}}` |
//! | `trash.json` | the answer to `vault-trashed`: the items in the trash; none when absent |
//! | `audit.json` | the answer to `audit-tail`: records, oldest first; none when absent |
//! | `history.json` | the earlier versions of KeePass entries by item id, oldest first: `{"<id>": [{"saved": "<RFC 3339>", "differs": [{"field": "password"}]}]}`; none when absent |
//! | `folders.json` | the folders of a KeePass database, the empty ones and those in the recycle bin too; the folders of the items when absent |
//!
//! The secrets are invented for the fixtures and protect nothing. The records of
//! `audit.json` are moved in time when the scenario opens, keeping the gaps between them,
//! so that the newest is a minute and a half old: a fixture written once always reads as
//! a log of the last few days. What the session does that the real daemon would log (a key
//! unlocked or locked, a field released or denied) is added to the log, and announced with
//! the `audit` event.
//!
//! Writes go to the vault held in memory: a login, note, card or identity created, edited,
//! trashed or restored after its dialog shows in the next `vault-items` and
//! `vault-trashed`, and passwords come from `chaveiro-passgen`, the agent's generator. The
//! scenario names the items the account would not write and the edits the server takes for
//! a conflict, so those answers can be seen. A KeePass database also lists, renames, moves,
//! removes and restores its folders, lists the history of an entry and restores a version of
//! it, and empties its recycle bin for good; a Bitwarden vault refuses those as the agent does.
//!
//! Quick unlock is off and available unless the scenario says otherwise, whatever system
//! the fixture runs on; turning it on waits for the dialog, as an unlock does. An agent
//! older than events or than item types does not know its requests.
//!
//! The settings of the Settings page are made from the status, and a save changes them in
//! memory. A save that loosens one waits for a dialog answered from the scenario's
//! `policy_answers`, as a policy edit does. An agent older than events does not know the
//! settings requests.

mod folders;
mod history;
mod merge;
pub mod several_vaults;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chaveiro_core::audit::WritePurpose;
use chaveiro_core::config_loosening::setting_loosens;
use chaveiro_proto::{
    AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditRecord, ConfigSettings, ControlError,
    DaemonStatus, ErrorCode, Event, NewVaultSource, PasswordRules, Request, Response, SecretText,
    SettingEdit, SettingValue, SettingsAgent, SettingsUpdate, SettingsVault, SettingsWindow,
    SshKey, SshKeyMaterial, SshKeyPolicy, SshKeyPolicyEdit, SshKeySource, SshKeyState, VaultCard,
    VaultCardChanges, VaultChange, VaultCollection, VaultCustomField, VaultFieldKind,
    VaultFieldSummary, VaultFieldValue, VaultIdentity, VaultIdentityChanges, VaultIdentityFields,
    VaultItem, VaultItemType, VaultKind, VaultListedCard, VaultListedIdentity, VaultLogin,
    VaultLoginChanges, VaultLoginMethod, VaultNewItem, VaultNewSshKey, VaultNote, VaultNoteChanges,
    VaultQuickUnlock, VaultSshKeyChanges, VaultSshKeyCreated, VaultSshKeyPolicy, VaultState,
    VaultStatus, VaultWritten, parse_rfc3339_utc, rfc3339_utc,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::daemon::{Daemon, DaemonError, EventFeed, Withdrawal};
use crate::fields::{FieldSource, fields_of};

/// How a scenario differs from the data its files hold. Every field is optional.
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Scenario {
    /// A directory, relative to this one, to read the files this one lacks from.
    pub base: Option<PathBuf>,
    /// Behave as if no agent were running: every request fails to connect.
    pub absent: bool,
    /// The vault's state, in place of the one in `status.json`.
    pub vault_state: Option<VaultState>,
    /// Why the latest sync failed, in place of the one in `status.json`. Every sync in the
    /// session fails with it too.
    pub sync_problem: Option<String>,
    /// The email `[vault]` of the configuration names, used by a login that names none.
    pub configured_email: Option<String>,
    /// The collections of the account's organizations that a new item may go in; none by
    /// default.
    pub collections: Vec<VaultCollection>,
    /// Make up this many items in place of `items.json`.
    pub generated_items: Option<usize>,
    /// Make up this many audit records in place of `audit.json`.
    pub generated_audit: Option<usize>,
    /// How long a dialog of the daemon takes to be answered, in milliseconds: unlock,
    /// login, and every secret field while `gate` is `confirm`.
    pub dialog_ms: u64,
    /// How long a sync takes, in milliseconds.
    pub sync_ms: u64,
    /// `confirm` (the default) asks before each secret field; `none` releases it at once.
    pub gate: Option<String>,
    /// Fields whose dialog the user denies.
    pub deny_fields: Vec<String>,
    /// Behave as a daemon older than events: `watch` is a request it does not know, so the
    /// window falls back to polling. Its items do not list their filled fields, its keys
    /// do not say whether a passphrase protects them, and its status carries none of the
    /// vault's settings.
    pub without_events: bool,
    /// `clipboard_clear` of the configuration, in seconds; 30 when absent.
    pub clipboard_clear_seconds: Option<u64>,
    /// Subscriptions say this process is the window the daemon started.
    pub as_window: bool,
    /// The answers to the dialogs of policy edits, in turn: `approve` or `deny`. Once
    /// they run out, every edit is approved.
    pub policy_answers: Vec<String>,
    /// The answers to the dialogs of vault writes, in turn: `approve` or `deny`. Once
    /// they run out, every write is approved.
    pub write_answers: Vec<String>,
    /// Items the account would not write, by id, with the reason the agent gives: an
    /// organization's item, say. Edits and trashes of them are refused before any dialog.
    pub write_refusals: HashMap<String, String>,
    /// Items whose edit the server refuses after the dialog, as when another device
    /// changed them since the last sync. A path in it names a folder of a KeePass database
    /// whose change fails the same way.
    pub write_conflicts: Vec<String>,
    /// Behave as an agent older than the writes of notes, cards and identities and than
    /// the trash: its status lists none of their requests, it answers them as unknown,
    /// and it edits and trashes logins and SSH keys only. It is older than quick unlock
    /// too, as is an agent older than events.
    pub without_item_types: bool,
    /// Quick unlock is on when the scenario opens: the vault unlocks with Windows Hello.
    pub quick_unlock: bool,
    /// Why quick unlock cannot run on this device, as the agent says it; it can when
    /// absent, whatever system the fixture runs on.
    pub quick_unlock_unavailable: Option<String>,
    /// The user closes the dialog that turns quick unlock on without finishing it.
    pub deny_quick_unlock: bool,
    /// The vault deletes an item for good when it is trashed, as a KeePass database with its
    /// recycle bin off does: its status says so, and a trash removes the item with nothing
    /// left in the trash and answers `deleted_for_good`.
    pub trash_deletes_for_good: bool,
    /// The daemon lists and answers `replace-window`, though no new window starts. Without
    /// it the fixture is older than the request, so its window keeps its process when it
    /// hides after showing a secret: nothing would start the next one.
    pub replaces_window: bool,
    /// The agent is older than the merge of a moved item into an item of the other vault:
    /// its status lists `vault-move` but not `vault-merge-preview`, and a client that sent
    /// `into` anyway would see the item moved as a new one.
    pub without_merge: bool,
    /// The Unix time one-time codes are made for, in place of the system clock's: every
    /// code is the same, with the same seconds left. A multiple of 30 leaves 30 of them.
    pub totp_unix_seconds: Option<u64>,
}

/// The requests of quick unlock, which an agent older than them does not know.
const QUICK_UNLOCK_REQUESTS: [&str; 3] =
    ["vault-quick-unlock-status", "vault-quick-unlock-enable", "vault-quick-unlock-disable"];

/// `quick_unlock_max_age` of the fixtures' configuration: the default, 14 days.
const QUICK_UNLOCK_MAX_AGE: Duration = Duration::from_secs(14 * 86_400);

/// The requests an agent of [`Scenario::without_item_types`] does not know.
const ITEM_TYPE_REQUESTS: [&str; 10] = [
    "vault-create-note",
    "vault-edit-note",
    "vault-create-card",
    "vault-edit-card",
    "vault-create-identity",
    "vault-edit-identity",
    "vault-restore",
    "vault-trashed",
    "vault-collections",
    "vault-create-in-collections",
];

/// The requests an agent older than the folders, the history and the emptied recycle bin of
/// a KeePass database does not know.
const DATABASE_REQUESTS: [&str; 14] = [
    "vault-folders",
    "vault-folder-create",
    "vault-folder-rename",
    "vault-folder-move",
    "vault-folder-remove",
    "vault-folder-restore",
    "vault-history",
    "vault-history-password",
    "vault-history-restore",
    "vault-history-remove",
    "vault-trash-empty",
    "vault-delete",
    "vault-keepass-settings",
    "vault-keepass-settings-set",
];

/// The canned data and what the session changed in it.
#[derive(Debug)]
struct FixtureState {
    status: DaemonStatus,
    keys: Vec<SshKey>,
    /// What each vault key's item allows, by key name: its policy when the scenario opened.
    carried: HashMap<String, SshKeyPolicy>,
    /// How many policy dialogs were answered.
    policy_dialogs: usize,
    /// How many write dialogs were answered.
    write_dialogs: usize,
    /// How many items the session created, for their made-up ids.
    created: usize,
    items: Vec<VaultItem>,
    /// The folders of a KeePass database, which a folder write changes with its items.
    folders: folders::FolderTree,
    /// The earlier versions of the entries of a KeePass database, by item id.
    histories: history::Histories,
    /// The items in the trash, which keep their secrets for a restore.
    trash: Vec<VaultItem>,
    /// Every item's made-up values by id, the trash's included. Besides the secrets by
    /// their `vault-get` names, a note, card or identity written in the session keeps its
    /// other fields here, by the names of its request, for its subtitle.
    secrets: HashMap<String, HashMap<String, String>>,
    /// The audit log, oldest first.
    audit: Vec<AuditRecord>,
    /// When the copy of the vault was last brought from the server, for `synced_seconds_ago`.
    synced_at: Option<Instant>,
    started: Instant,
    /// The open subscriptions. One whose receiving end is gone is dropped at the next event.
    subscribers: Vec<Sender<Event>>,
    /// Quick unlock as the session turned it; `None` while it is as the scenario says.
    quick_unlock_on: Option<bool>,
    /// When the master password was last typed, from which quick unlock counts its age.
    password_typed_at: Instant,
    /// The settings as the session changed them; `None` until the first save.
    settings: Option<ConfigSettings>,
}

/// A daemon that answers from a scenario directory. See the [module documentation](self).
#[derive(Debug)]
pub struct FixtureDaemon {
    scenario: Scenario,
    state: Mutex<FixtureState>,
}

fn read_json<T: DeserializeOwned>(path: &Path, shape: &str) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|error| {
        format!("({}): expected a readable fixture file | received: {error}", path.display())
    })?;
    serde_json::from_str(&text)
        .map_err(|error| format!("({}): expected {shape} | received: {error}", path.display()))
}

/// The first of `directories` that holds `name`.
fn find_file(directories: &[PathBuf], name: &str) -> Option<PathBuf> {
    directories.iter().map(|directory| directory.join(name)).find(|path| path.is_file())
}

fn unix_seconds() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}

/// A six-digit code that changes every 30 seconds, as a TOTP code does.
fn made_up_totp(seed: &str, unix: u64) -> (String, u32) {
    let step = unix / 30;
    let mixed = seed.bytes().fold(step.wrapping_mul(2_654_435_761), |hash, byte| {
        hash.rotate_left(5) ^ u64::from(byte).wrapping_mul(0x9e37_79b9)
    });
    let remaining = 30 - u32::try_from(unix % 30).unwrap_or(0);
    (format!("{:06}", mixed % 1_000_000), remaining)
}

const GENERATED_NAMES: [&str; 24] = [
    "Atlas",
    "Borealis",
    "Cobalt",
    "Dune",
    "Ember",
    "Fjord",
    "Garnet",
    "Harbor",
    "Indigo",
    "Juniper",
    "Kestrel",
    "Lumen",
    "Meridian",
    "Nimbus",
    "Onyx",
    "Pioneer",
    "Quartz",
    "Riverbank",
    "Summit",
    "Tundra",
    "Umber",
    "Vertex",
    "Willow",
    "Zephyr",
];

/// An item with nothing beyond its `id`, `name` and type, for the caller to write the rest
/// over. `VaultItem` has no `Default`, so that the agent's own listing fails to build when it
/// misses a field.
pub(crate) fn bare_item(
    id: impl Into<String>,
    name: impl Into<String>,
    item_type: VaultItemType,
) -> VaultItem {
    VaultItem {
        id: id.into(),
        name: name.into(),
        item_type,
        subtitle: None,
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

/// `count` items made up from a fixed list of words, mostly logins, the same every time.
fn generated_items(count: usize) -> Vec<VaultItem> {
    (0..count)
        .map(|index| {
            let word =
                GENERATED_NAMES.get(index % GENERATED_NAMES.len()).copied().unwrap_or("Item");
            let item_type = match index % 10 {
                7 => VaultItemType::SecureNote,
                8 => VaultItemType::Card,
                9 => VaultItemType::Identity,
                _ => VaultItemType::Login,
            };
            let host =
                format!("{}{}.example.com", word.to_lowercase(), index / GENERATED_NAMES.len());
            let id = format!("{index:08x}-0000-4000-8000-{index:012x}");
            let name = format!("{word} {}", index / GENERATED_NAMES.len() + 1);
            VaultItem {
                subtitle: match item_type {
                    VaultItemType::Login => Some(format!("user{index}@{host}")),
                    VaultItemType::Card => Some(format!("Visa, *{:04}", index % 10_000)),
                    VaultItemType::Identity => Some(format!("{word} Person")),
                    _ => None,
                },
                uris: if item_type == VaultItemType::Login {
                    vec![format!("https://{host}")]
                } else {
                    Vec::new()
                },
                ..bare_item(id, name, item_type)
            }
        })
        .collect()
}

/// How old the newest record of a scenario's log is when the scenario opens.
const NEWEST_RECORD_AGE_SECONDS: u64 = 90;

/// Moves `records` in time, keeping the gaps between them, so that the newest is
/// `NEWEST_RECORD_AGE_SECONDS` before `now_unix`. A record whose time does not read as
/// one keeps it.
fn rebased(records: Vec<AuditRecord>, now_unix: u64) -> Vec<AuditRecord> {
    let unix_of = |record: &AuditRecord| {
        parse_rfc3339_utc(&record.time)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|elapsed| elapsed.as_secs())
    };
    let Some(newest) = records.iter().filter_map(unix_of).max() else { return records };
    let target = now_unix.saturating_sub(NEWEST_RECORD_AGE_SECONDS);
    records
        .into_iter()
        .map(|mut record| {
            if let Some(unix) = unix_of(&record) {
                // Newest minus this one is the gap; the minus is never negative.
                let moved = target.saturating_sub(newest.saturating_sub(unix));
                record.time = rfc3339_utc(UNIX_EPOCH + Duration::from_secs(moved));
            }
            record
        })
        .collect()
}

/// `count` records made up from fixed lists, a refusal among every eight, spread over the
/// `count` minutes before `now_unix` in steps of a minute; the same every time.
fn generated_audit(count: usize, now_unix: u64) -> Vec<AuditRecord> {
    const KEYS: [&str; 4] = ["infra", "git-signing", "backup", "deploy"];
    const HOSTS: [&str; 4] =
        ["web1.example.com", "db2.example.com", "git.example.com", "bastion.example.com"];
    const PROGRAMS: [(&str, &str); 3] = [("ssh", "zsh"), ("git", "code"), ("rsync", "bash")];
    // The `index`th of a list that repeats.
    fn nth<T: Copy + Default>(list: &[T], index: usize) -> T {
        list.get(index % list.len().max(1)).copied().unwrap_or_default()
    }
    (0..count)
        .map(|index| {
            let age_minutes = u64::try_from(count - index).unwrap_or(u64::MAX);
            let time = rfc3339_utc(
                UNIX_EPOCH + Duration::from_secs(now_unix.saturating_sub(age_minutes * 60)),
            );
            let (program, parent) = nth(&PROGRAMS, index);
            let refused = index % 8 == 7;
            let event = AuditEvent {
                reason: refused.then(|| "origin-not-allowed".to_owned()),
                subject: Some(nth(&KEYS, index).to_owned()),
                subject_id: Some(format!("SHA256:made-up-{:04}", index % KEYS.len())),
                purpose: Some(format!("login ana{}", index % 3)),
                host: Some(nth(&HOSTS, index).to_owned()),
                origin: Some(
                    if refused { "forwarded:bastion.example.com" } else { "local" }.to_owned(),
                ),
                approval: (!refused)
                    .then(|| if index.is_multiple_of(5) { "confirm" } else { "none" }.to_owned()),
                process: Some(AuditProcess {
                    pid: u32::try_from(4000 + index % 900).unwrap_or(4000),
                    name: program.to_owned(),
                    executable: Some(format!("/usr/bin/{program}")),
                    ancestors: vec![parent.to_owned()],
                }),
                ..AuditEvent::new(
                    AuditAction::Sign,
                    if refused { AuditOutcome::Refused } else { AuditOutcome::Allowed },
                )
            };
            AuditRecord { time, event }
        })
        .collect()
}

fn refusal(code: ErrorCode, message: impl Into<String>) -> DaemonError {
    DaemonError::Refused(ControlError::new(code, message))
}

/// What a daemon older than the request named `name` answers it with.
fn unknown_request(name: &str) -> DaemonError {
    refusal(
        ErrorCode::UnknownRequest,
        format!("(request): expected a request this daemon knows | received: {name:?}"),
    )
}

/// How long a key with `retain` stays unlocked, in seconds: `8h`, `15m` and `30s` are
/// times; `session` and anything else last until logout, which has no count.
fn retained_seconds(retain: &str) -> Option<u64> {
    let unit = match retain.chars().last()? {
        'h' => 3600,
        'm' => 60,
        's' => 1,
        _ => return None,
    };
    let count: u64 = retain.get(..retain.len().saturating_sub(1))?.parse().ok()?;
    count.checked_mul(unit)
}

/// A refusal with the reason the daemon's audit log would record.
fn refusal_for(code: ErrorCode, reason: &str, message: impl Into<String>) -> DaemonError {
    DaemonError::Refused(ControlError::new(code, message).with_reason(reason))
}

/// The names of the fields of `item` that hold a value, as `vault-items` lists them:
/// user name and websites from the listing, the rest from the made-up secrets.
fn filled_fields_of(item: &VaultItem, secrets: Option<&HashMap<String, String>>) -> Vec<String> {
    fields_of(item.item_type)
        .iter()
        .filter(|spec| match spec.source {
            FieldSource::Subtitle => item.subtitle.as_ref().is_some_and(|text| !text.is_empty()),
            FieldSource::Uris => item.uris.iter().any(|uri| !uri.is_empty()),
            FieldSource::Daemon => secrets.is_some_and(|stored| stored.contains_key(spec.name)),
        })
        .map(|spec| spec.name.to_owned())
        .collect()
}

/// Whether every word is in the name, subtitle or URIs of `item`, or in its notes or a
/// text custom field among `secrets`.
fn holds_every_word(
    item: &VaultItem,
    secrets: Option<&HashMap<String, String>>,
    words: &[String],
) -> bool {
    let text_fields = item
        .custom_fields
        .iter()
        .flatten()
        .filter(|field| field.kind == VaultFieldKind::Text && !item.reprompt)
        .map(|field| field.name.as_str());
    let notes = (!item.reprompt).then_some("notes");
    let held = notes.into_iter().chain(text_fields).filter_map(|name| secrets?.get(name));
    let texts: Vec<String> = std::iter::once(&item.name)
        .chain(&item.subtitle)
        .chain(&item.uris)
        .chain(held)
        .map(|text| text.to_lowercase())
        .collect();
    words.iter().all(|word| texts.iter().any(|text| text.contains(word.as_str())))
}

/// The fields of `item` that hold a value in `held`: those of its type, then the custom
/// fields it lists.
fn filled_with_custom(item: &VaultItem, held: &HashMap<String, String>) -> Vec<String> {
    let mut filled = filled_fields_of(item, Some(held));
    filled.extend(
        item.custom_fields
            .iter()
            .flatten()
            .filter(|field| held.contains_key(&field.name))
            .map(|field| field.name.clone()),
    );
    filled
}

impl FixtureDaemon {
    /// Reads the scenario in `directory`.
    ///
    /// # Errors
    ///
    /// A message naming the file that is missing or not of the expected shape.
    pub fn open(directory: &Path) -> Result<Self, String> {
        let scenario: Scenario =
            read_json(&directory.join("fixture.json"), "a fixture scenario object")?;
        let mut directories = vec![directory.to_path_buf()];
        if let Some(base) = &scenario.base {
            directories.push(directory.join(base));
        }
        let required = |name: &str| {
            find_file(&directories, name).ok_or_else(|| {
                format!(
                    "({name}): expected it in {} or its base | received: no such file",
                    directory.display()
                )
            })
        };
        let mut status: DaemonStatus =
            read_json(&required("status.json")?, "the answer to `status`")?;
        let keys: Vec<SshKey> = read_json(&required("ssh-keys.json")?, "a list of SSH keys")?;
        let items = match scenario.generated_items {
            Some(count) => generated_items(count),
            None => read_json(&required("items.json")?, "a list of vault items")?,
        };
        let mut secrets: HashMap<String, HashMap<String, String>> =
            match find_file(&directories, "secrets.json") {
                Some(path) => read_json(&path, "field values by item id")?,
                None => HashMap::new(),
            };
        let audit = match (scenario.generated_audit, find_file(&directories, "audit.json")) {
            (Some(count), _) => generated_audit(count, unix_seconds()),
            (None, Some(path)) => {
                let records: Vec<AuditRecord> = read_json(&path, "a list of audit records")?;
                rebased(records, unix_seconds())
            }
            (None, None) => Vec::new(),
        };
        let mut folders: folders::FolderTree = match find_file(&directories, "folders.json") {
            Some(path) => read_json(&path, "the folders of a database")?,
            None => folders::FolderTree::default(),
        };
        folders.include_folders_of(&items);
        let histories: history::Histories = match find_file(&directories, "history.json") {
            Some(path) => read_json(&path, "the history of the entries")?,
            None => history::Histories::new(),
        };
        let mut items = items;
        let mut trash: Vec<VaultItem> = match find_file(&directories, "trash.json") {
            Some(path) => read_json(&path, "a list of vault items")?,
            None => Vec::new(),
        };
        // The plain fields a card or an identity lists are kept with its other values, so
        // an edit of one of them changes what the next listing says.
        for item in items.iter().chain(&trash) {
            let plain = listed_plain_values(item);
            if !plain.is_empty() {
                secrets.entry(item.id.clone()).or_default().extend(plain);
            }
        }
        // Made-up items say nothing of their fields, as a daemon older than the list.
        if scenario.generated_items.is_none() && !scenario.without_events {
            let none = HashMap::new();
            for item in items.iter_mut().chain(&mut trash) {
                let held = secrets.get(&item.id).unwrap_or(&none);
                if item.item_type == VaultItemType::Login {
                    // A custom field `items.json` gives no kind is text.
                    let custom = item.custom_fields.clone().unwrap_or_else(|| {
                        let mut names: Vec<&String> = held
                            .keys()
                            .filter(|name| !LOGIN_FIELDS.contains(&name.as_str()))
                            .collect();
                        names.sort();
                        names
                            .into_iter()
                            .map(|name| VaultFieldSummary {
                                name: name.clone(),
                                kind: VaultFieldKind::Text,
                            })
                            .collect()
                    });
                    item.custom_fields = Some(custom);
                } else {
                    // Another kind lists the fields `items.json` gives it, and no others.
                    item.custom_fields.get_or_insert_with(Vec::new);
                }
                if item.filled_fields.is_none() {
                    item.filled_fields = Some(filled_with_custom(item, held));
                }
            }
        }
        if let Some(vault) = &mut status.vault {
            if let Some(state) = scenario.vault_state {
                vault.state = state;
                if state == VaultState::LoggedOut {
                    vault.account = None;
                    vault.synced_seconds_ago = None;
                }
            }
            if scenario.sync_problem.is_some() {
                vault.sync_problem.clone_from(&scenario.sync_problem);
            }
        }
        let now = Instant::now();
        let synced_at = status
            .vault
            .as_ref()
            .and_then(|vault| vault.synced_seconds_ago)
            .and_then(|seconds| now.checked_sub(Duration::from_secs(seconds)));
        let started = now.checked_sub(Duration::from_secs(status.uptime_seconds)).unwrap_or(now);
        Ok(Self {
            scenario,
            state: Mutex::new(FixtureState {
                status,
                carried: keys
                    .iter()
                    .filter(|key| key.source == SshKeySource::Vault)
                    .map(|key| (key.name.clone(), key.policy.clone()))
                    .collect(),
                policy_dialogs: 0,
                write_dialogs: 0,
                created: 0,
                keys,
                items,
                folders,
                histories,
                trash,
                secrets,
                audit,
                synced_at,
                started,
                subscribers: Vec::new(),
                quick_unlock_on: None,
                password_typed_at: now,
                settings: None,
            }),
        })
    }

    /// Reads the scenario in `directory`, then lets `adjust` change it, for a variant no
    /// directory holds. What the scenario sets up when it opens (the vault's state, a sync
    /// problem, made-up items, the filled fields) keeps the directory's value.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn with_scenario(
        directory: &Path,
        adjust: impl FnOnce(&mut Scenario),
    ) -> Result<Self, String> {
        let mut daemon = Self::open(directory)?;
        adjust(&mut daemon.scenario);
        Ok(daemon)
    }

    /// The daemon with one more login in its vault, made as `vault-create-login` makes
    /// it, for a scenario no directory holds: two vaults that hold a login of one name, for
    /// a merge.
    ///
    /// # Errors
    ///
    /// A message with what the daemon answered, when it did not create the login.
    pub fn holding_login(self, login: VaultLogin) -> Result<Self, String> {
        match self.call(&Request::VaultCreateLogin { login }) {
            Ok(Response::VaultWritten(_)) => Ok(self),
            other => Err(format!(
                "(fixture login): expected the login to be created | received: {other:?}"
            )),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, FixtureState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Whether the vault is a database file, from the `state` the caller already holds (the
    /// lock is not reentrant).
    fn is_database(state: &FixtureState) -> bool {
        state.status.vault.as_ref().is_some_and(|vault| vault.kind == VaultKind::Keepass)
    }

    /// Sends `event` to every subscription, as the daemon does after a change.
    fn publish(&self, event: &Event) {
        self.state().subscribers.retain(|subscriber| subscriber.send(event.clone()).is_ok());
    }

    /// Publishes a change of the fixture's one vault, named as the daemon names a `[vault]`
    /// section.
    fn publish_vault(&self, change: VaultChange) {
        self.publish(&Event::Vault { change, vault: Some("default".into()) });
    }

    /// Waits as long as the scenario says a dialog of the daemon takes to be answered.
    fn answer_dialog(&self) {
        thread::sleep(Duration::from_millis(self.scenario.dialog_ms));
    }

    fn vault_status(&self) -> Result<VaultStatus, DaemonError> {
        let state = self.state();
        let mut vault = state.status.vault.clone().ok_or_else(|| {
            refusal(ErrorCode::NoVault, "(vault): expected a [vault] section | received: none")
        })?;
        vault.synced_seconds_ago = state.synced_at.map(|at| at.elapsed().as_secs());
        if vault.state == VaultState::LoggedOut {
            vault.synced_seconds_ago = None;
        }
        if !self.scenario.without_events {
            vault.configured_email.clone_from(&self.scenario.configured_email);
            vault.cli_gate = Some(self.scenario.gate.clone().unwrap_or_else(|| "confirm".into()));
            vault.clipboard_clear_seconds =
                Some(self.scenario.clipboard_clear_seconds.unwrap_or(30));
            vault.trash_deletes_for_good |= self.scenario.trash_deletes_for_good;
        }
        Ok(vault)
    }

    fn set_vault(&self, change: impl FnOnce(&mut VaultStatus, &mut Option<Instant>)) {
        let mut state = self.state();
        let FixtureState { status, synced_at, .. } = &mut *state;
        if let Some(vault) = &mut status.vault {
            change(vault, synced_at);
        }
    }

    fn require_state(&self, wanted: VaultState, doing: &str) -> Result<VaultStatus, DaemonError> {
        let vault = self.vault_status()?;
        match (vault.state, wanted) {
            (VaultState::LoggedOut, _) if wanted != VaultState::LoggedOut => Err(refusal(
                ErrorCode::VaultLoggedOut,
                format!(
                    "(vault {}): expected an account on this device to {doing} | received: none; `chaveiro vault login` first",
                    vault.server
                ),
            )),
            (VaultState::Locked, VaultState::Unlocked) => Err(refusal(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to {doing} | received: locked",
                    vault.server
                ),
            )),
            _ => Ok(vault),
        }
    }

    fn unlock(&self) -> Result<Response, DaemonError> {
        let vault = self.require_state(VaultState::Locked, "unlock")?;
        if vault.state == VaultState::Locked {
            self.answer_dialog();
            // The dialog runs Windows Hello when quick unlock can; else the password counts
            // as typed again.
            let windows_hello =
                self.quick_unlock_on() && self.scenario.quick_unlock_unavailable.is_none();
            if !windows_hello {
                self.state().password_typed_at = Instant::now();
            }
            self.set_vault(|vault, synced_at| {
                vault.state = VaultState::Unlocked;
                *synced_at = Some(Instant::now());
            });
            self.publish_vault(VaultChange::Unlocked);
            let approval = if windows_hello { "quick-unlock" } else { "master-password" };
            self.record_audit(AuditEvent {
                subject: vault.account,
                approval: Some(approval.to_owned()),
                ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
            });
        }
        self.vault_status().map(Response::Vault)
    }

    /// Whether quick unlock is on: as the session turned it, else as the scenario says.
    fn quick_unlock_on(&self) -> bool {
        self.state().quick_unlock_on.unwrap_or(self.scenario.quick_unlock)
    }

    /// An agent older than quick unlock: one older than events or than item types.
    const fn older_than_quick_unlock(&self) -> bool {
        self.scenario.without_events || self.scenario.without_item_types
    }

    /// The answer to `vault-quick-unlock-status`, and to a switch that went through.
    fn quick_unlock_status(&self) -> Result<Response, DaemonError> {
        self.vault_status()?;
        let enabled = self.quick_unlock_on();
        let max_age = QUICK_UNLOCK_MAX_AGE.as_secs();
        let typed_ago = self.state().password_typed_at.elapsed().as_secs();
        Ok(Response::VaultQuickUnlock(VaultQuickUnlock {
            enabled,
            unusable: None,
            unavailable: self.scenario.quick_unlock_unavailable.clone(),
            expires_in_seconds: enabled.then(|| max_age.saturating_sub(typed_ago)),
            needs_password_first: false,
            max_age_seconds: max_age,
            login_password: false,
            key_login_password: None,
            warning: chaveiro_core::quick_unlock::warning(QUICK_UNLOCK_MAX_AGE, true).into(),
        }))
    }

    /// Turns quick unlock on as the agent does: an unlocked vault, Windows Hello ready, and
    /// the dialog, which takes the master password and then Windows Hello, answered.
    fn enable_quick_unlock(&self) -> Result<Response, DaemonError> {
        let vault = self.require_state(VaultState::Unlocked, "turn quick unlock on")?;
        if let Some(reason) = &self.scenario.quick_unlock_unavailable {
            return Err(refusal(
                ErrorCode::Failed,
                format!("(quick unlock): expected Windows Hello ready to use | received: {reason}"),
            ));
        }
        self.answer_dialog();
        let turned = |outcome| AuditEvent {
            subject: vault.account.clone(),
            purpose: Some("quick-unlock on".to_owned()),
            ..AuditEvent::new(AuditAction::Policy, outcome)
        };
        if self.scenario.deny_quick_unlock {
            self.record_audit(AuditEvent {
                reason: Some("user-denied".to_owned()),
                ..turned(AuditOutcome::Denied)
            });
            return Err(refusal_for(
                ErrorCode::NotApproved,
                "user-denied",
                "(turn quick unlock on): expected the master password and Windows Hello in the \
                 dialog | received: the dialog was denied",
            ));
        }
        {
            let mut state = self.state();
            state.quick_unlock_on = Some(true);
            state.password_typed_at = Instant::now();
        }
        self.record_audit(AuditEvent {
            approval: Some("master-password".to_owned()),
            ..turned(AuditOutcome::Allowed)
        });
        self.quick_unlock_status()
    }

    /// Turns quick unlock off, without a dialog; logged out, there is nothing to turn off.
    fn disable_quick_unlock(&self) -> Result<Response, DaemonError> {
        let vault = self.vault_status()?;
        if vault.state != VaultState::LoggedOut && self.quick_unlock_on() {
            self.state().quick_unlock_on = Some(false);
            self.record_audit(AuditEvent {
                subject: vault.account,
                purpose: Some("quick-unlock off".to_owned()),
                ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Allowed)
            });
        }
        self.quick_unlock_status()
    }

    /// The newest `limit` records of the log, oldest first, as the agent answers.
    fn audit_tail(&self, limit: u32) -> Response {
        // The agent's own ceiling.
        let wanted = usize::try_from(limit.min(10_000)).unwrap_or(usize::MAX);
        let state = self.state();
        let skipped = state.audit.len().saturating_sub(wanted);
        Response::AuditTail { records: state.audit.iter().skip(skipped).cloned().collect() }
    }

    /// Adds what the window just did to the log, as the daemon would write it, and tells
    /// the subscriptions that the log grew.
    fn record_audit(&self, event: AuditEvent) {
        let event = AuditEvent {
            origin: Some("local".to_owned()),
            process: Some(AuditProcess {
                pid: std::process::id(),
                name: "chaveiro-gui".to_owned(),
                executable: None,
                ancestors: Vec::new(),
            }),
            ..event
        };
        self.state().audit.push(AuditRecord { time: rfc3339_utc(SystemTime::now()), event });
        self.publish(&Event::Audit);
    }

    fn login(&self, email: Option<&str>) -> Result<Response, DaemonError> {
        let vault = self.vault_status()?;
        let email = email
            .map(str::trim)
            .filter(|email| !email.is_empty())
            .map(str::to_owned)
            .or_else(|| self.scenario.configured_email.clone())
            .or(vault.account);
        let Some(email) = email else {
            return Err(refusal(
                ErrorCode::Malformed,
                "(vault login): expected the account's email, in the request or as `email` in [vault] | received: neither",
            ));
        };
        self.answer_dialog();
        self.set_vault(|vault, synced_at| {
            vault.state = VaultState::Unlocked;
            vault.account = Some(email);
            vault.login_required = false;
            vault.reason = None;
            *synced_at = Some(Instant::now());
        });
        self.publish_vault(VaultChange::Replaced);
        self.vault_status().map(Response::Vault)
    }

    fn sync(&self) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "sync")?;
        thread::sleep(Duration::from_millis(self.scenario.sync_ms));
        if let Some(problem) = &self.scenario.sync_problem {
            self.publish_vault(VaultChange::SyncFailed);
            return Err(DaemonError::Refused(ControlError::new(
                ErrorCode::Failed,
                problem.clone(),
            )));
        }
        self.set_vault(|vault, synced_at| {
            vault.sync_problem = None;
            *synced_at = Some(Instant::now());
        });
        self.publish_vault(VaultChange::Replaced);
        self.vault_status().map(Response::Vault)
    }

    fn lock_keys(&self, name: Option<&str>) -> Result<Response, DaemonError> {
        let mut state = self.state();
        if let Some(name) = name
            && !state.keys.iter().any(|key| key.name == name)
        {
            let known: Vec<&str> = state.keys.iter().map(|key| key.name.as_str()).collect();
            return Err(refusal(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {} | received: {name:?}", known.join(", ")),
            ));
        }
        let mut locked = Vec::new();
        for key in &mut state.keys {
            if name.is_none_or(|name| key.name == name)
                && matches!(key.state, SshKeyState::Unlocked { .. })
            {
                key.state = SshKeyState::Locked;
                locked.push((key.name.clone(), key.fingerprint.clone()));
            }
        }
        drop(state);
        if !locked.is_empty() {
            self.publish(&Event::SshKeys);
            // One record per lock, naming the key only when it was one, as the agent does.
            let (subject, subject_id) = match locked.as_slice() {
                [(name, fingerprint)] => (Some(name.clone()), Some(fingerprint.clone())),
                _ => (None, None),
            };
            self.record_audit(AuditEvent {
                reason: Some("user".to_owned()),
                subject,
                subject_id,
                origin: Some("local".to_owned()),
                ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
            });
        }
        Ok(Response::SshLocked { locked: u32::try_from(locked.len()).unwrap_or(u32::MAX) })
    }

    /// Unlocks the key `name` as if the passphrase had been typed in the agent's dialog,
    /// for the time its policy's `retain` names.
    fn unlock_key(&self, name: &str) -> Result<Response, DaemonError> {
        let mut state = self.state();
        let known: Vec<String> = state.keys.iter().map(|key| key.name.clone()).collect();
        let Some(key) = state.keys.iter_mut().find(|key| key.name == name) else {
            return Err(refusal(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {} | received: {name:?}", known.join(", ")),
            ));
        };
        if let SshKeyState::Unlocked { remaining_seconds } = key.state {
            return Ok(Response::SshUnlocked {
                key: name.to_owned(),
                already: true,
                remaining_seconds,
            });
        }
        if key.passphrase == Some(false) {
            return Err(refusal(
                ErrorCode::NotAllowed,
                format!(
                    "(ssh-unlock {name}): expected a key file with a passphrase | received: \
                     one without, which needs no unlock"
                ),
            ));
        }
        let remaining_seconds = retained_seconds(&key.policy.retain);
        // The dialog takes its time; the state stays readable meanwhile.
        drop(state);
        self.answer_dialog();
        let mut state = self.state();
        if let Some(key) = state.keys.iter_mut().find(|key| key.name == name) {
            key.state = SshKeyState::Unlocked { remaining_seconds };
        }
        drop(state);
        self.publish(&Event::SshKeys);
        self.record_audit(AuditEvent {
            subject: Some(name.to_owned()),
            approval: Some("passphrase".to_owned()),
            ..AuditEvent::new(AuditAction::Unlock, AuditOutcome::Allowed)
        });
        Ok(Response::SshUnlocked { key: name.to_owned(), already: false, remaining_seconds })
    }

    /// What an edit of `key`'s policy may do, as the agent reports it: anything for a key
    /// file; at most the item's policy for a vault key, and nothing while the vault is locked.
    fn policy_edit_of(&self, key: &SshKey) -> SshKeyPolicyEdit {
        if matches!(
            key.source,
            SshKeySource::File
                | SshKeySource::SecurityKey
                | SshKeySource::Tpm
                | SshKeySource::SecureEnclave
        ) {
            return SshKeyPolicyEdit::default();
        }
        let state = self.state();
        let unlocked =
            state.status.vault.as_ref().is_some_and(|vault| vault.state == VaultState::Unlocked);
        if unlocked {
            SshKeyPolicyEdit { ceiling: state.carried.get(&key.name).cloned(), blocked: None }
        } else {
            SshKeyPolicyEdit {
                ceiling: None,
                blocked: Some("unlock the vault to change the policy of its keys".to_owned()),
            }
        }
    }

    /// Gives key `name` the policy `wanted`, checked as the agent checks it, after a
    /// dialog the scenario answers. Nothing is written anywhere.
    fn set_policy(&self, name: &str, wanted: &SshKeyPolicy) -> Result<Response, DaemonError> {
        use chaveiro_core::policy_change::{PolicyText, changes_line, policy_changes};

        let parse = |policy: &SshKeyPolicy| {
            PolicyText {
                gate: &policy.gate,
                retain: &policy.retain,
                max_retain: &policy.max_retain,
                relock_on: &policy.relock_on,
                origins: &policy.origins,
                gui_only: policy.gui_only,
                burst: policy.burst,
                sign_session: &policy.sign_session,
            }
            .parse(name)
            .map_err(|errors| {
                let lines: Vec<String> = errors.iter().map(ToString::to_string).collect();
                refusal_for(ErrorCode::InvalidConfiguration, "invalid-policy", lines.join("\n"))
            })
        };
        let key = self.state().keys.iter().find(|key| key.name == name).cloned();
        let Some(key) = key else {
            let known: Vec<String> = self.state().keys.iter().map(|key| key.name.clone()).collect();
            return Err(refusal(
                ErrorCode::UnknownKey,
                format!("(key): expected one of: {} | received: {name:?}", known.join(", ")),
            ));
        };
        let requested = parse(wanted)?;
        let changes = policy_changes(&parse(&key.policy)?, &requested);
        let lines: Vec<String> = changes.iter().map(ToString::to_string).collect();
        if changes.is_empty() {
            return Ok(Response::SshPolicySet { key: Box::new(key), changes: lines });
        }
        let edit = self.policy_edit_of(&key);
        if let Some(blocked) = edit.blocked {
            return Err(refusal_for(
                ErrorCode::VaultLocked,
                "vault-locked",
                format!("(vault): expected an unlocked vault | received: locked; {blocked}"),
            ));
        }
        if let Some(ceiling) = &edit.ceiling {
            let beyond: Vec<String> = policy_changes(&parse(ceiling)?, &requested)
                .into_iter()
                .filter(|change| change.loosens)
                .map(|change| {
                    format!(
                        "(keys.{name}.{}): expected at most what the vault item allows, {} | \
                         received: {}",
                        change.setting, change.from, change.to
                    )
                })
                .collect();
            if !beyond.is_empty() {
                return Err(refusal_for(ErrorCode::NotAllowed, "beyond-item", beyond.join("\n")));
            }
        }
        let loosens = changes.iter().any(|change| change.loosens);
        let approval = match (loosens, key.source) {
            (false, _) => "confirm",
            (true, SshKeySource::Vault) => "master-password",
            (true, SshKeySource::File) if key.passphrase == Some(true) => "passphrase",
            (
                true,
                SshKeySource::File
                | SshKeySource::SecurityKey
                | SshKeySource::Tpm
                | SshKeySource::SecureEnclave
                | SshKeySource::Other,
            ) => "confirm",
        };
        self.answer_dialog();
        let answer = {
            let mut state = self.state();
            let answer = self.scenario.policy_answers.get(state.policy_dialogs).cloned();
            state.policy_dialogs += 1;
            answer
        };
        let purpose = Some(changes_line(&changes));
        if answer.as_deref() == Some("deny") {
            self.record_audit(AuditEvent {
                subject: Some(name.to_owned()),
                subject_id: Some(key.fingerprint.clone()),
                purpose,
                reason: Some("user-denied".to_owned()),
                ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Denied)
            });
            return Err(refusal_for(
                ErrorCode::NotApproved,
                "user-denied",
                format!(
                    "(ssh policy {name:?}): expected an approval in the dialog | received: the \
                     dialog was denied"
                ),
            ));
        }
        let saved = SshKey { policy: wanted.clone(), ..key };
        if let Some(held) = self.state().keys.iter_mut().find(|held| held.name == name) {
            *held = saved.clone();
        }
        self.publish(&Event::SshKeys);
        self.record_audit(AuditEvent {
            subject: Some(name.to_owned()),
            subject_id: Some(saved.fingerprint.clone()),
            purpose,
            approval: Some(approval.to_owned()),
            ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Allowed)
        });
        let saved = SshKey { policy_edit: Some(self.policy_edit_of(&saved)), ..saved };
        Ok(Response::SshPolicySet { key: Box::new(saved), changes: lines })
    }

    /// The settings in force: those the session saved, or those the status implies.
    fn settings(&self) -> ConfigSettings {
        if let Some(saved) = &self.state().settings {
            return saved.clone();
        }
        let vault = self.vault_status().ok();
        let state = self.state();
        let status = &state.status;
        let source = |vault: &VaultStatus| SettingsVault {
            name: String::new(),
            table: "vault".to_owned(),
            kind: vault.kind,
            source: vault.server.clone(),
            email: vault.configured_email.clone(),
            lock_after: "15m".to_owned(),
            relock_on: vec!["screen-lock".to_owned(), "suspend".to_owned()],
            cli_gate: vault.cli_gate.clone().unwrap_or_else(|| "confirm".to_owned()),
            clipboard_clear: format!("{}s", vault.clipboard_clear_seconds.unwrap_or(30)),
            sync_interval: "5m".to_owned(),
            quick_unlock_max_age: "7d".to_owned(),
            quick_unlock_after_restart: false,
            quick_unlock_login_password: false,
        };
        let vaults = if status.vaults.len() > 1 {
            status
                .vaults
                .iter()
                .map(|row| SettingsVault {
                    name: row.name.clone(),
                    table: format!("vaults.{}", row.name),
                    lock_after: row.lock_after.clone(),
                    relock_on: row.relock_on.clone(),
                    ..source(&row.status)
                })
                .collect()
        } else {
            vault.iter().map(source).collect()
        };
        ConfigSettings {
            config_file: status.config_file.clone(),
            agent: SettingsAgent {
                prompt_timeout: "1m".to_owned(),
                burst: "10s".to_owned(),
                language: None,
                allow_screen_capture: false,
                prompter: None,
            },
            window: SettingsWindow {
                tray: true,
                start_in_tray: false,
                shortcut: None,
                auto_type: Some(false),
            },
            update: Some(SettingsUpdate {
                check: true,
                channel: None,
                default_channel: "stable".to_owned(),
                install: "ask".to_owned(),
            }),
            vaults,
        }
    }

    /// Saves `edits` to the settings in memory, after a dialog when one loosens.
    fn set_settings(&self, edits: &[SettingEdit]) -> Result<Response, DaemonError> {
        let before = self.settings();
        let mut after = before.clone();
        let mut changes = Vec::new();
        let mut loosens = false;
        for edit in edits {
            let Some((was, is)) = apply_setting(&mut after, edit) else {
                return Err(refusal_for(
                    ErrorCode::NotAllowed,
                    "not-editable",
                    format!(
                        "(setting): expected one the Settings page changes | received: {:?}",
                        edit.setting
                    ),
                ));
            };
            if was != is {
                loosens |= setting_loosens(&edit.setting, &was, &is);
                changes.push(format!("{} {was} → {is}", edit.setting));
            }
        }
        if changes.is_empty() {
            return Ok(Response::SettingsSet { settings: Box::new(before), changes });
        }
        if loosens {
            self.answer_dialog();
            let answer = {
                let mut state = self.state();
                let answer = self.scenario.policy_answers.get(state.policy_dialogs).cloned();
                state.policy_dialogs += 1;
                answer
            };
            if answer.as_deref() == Some("deny") {
                self.record_audit(AuditEvent {
                    subject: Some("settings".to_owned()),
                    purpose: Some(format!("settings: {}", changes.join("; "))),
                    reason: Some("user-denied".to_owned()),
                    ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Denied)
                });
                return Err(refusal_for(
                    ErrorCode::NotApproved,
                    "user-denied",
                    "(settings): expected an approval in the dialog | received: the dialog was \
                     denied. Nothing was written."
                        .to_owned(),
                ));
            }
        }
        self.state().settings = Some(after.clone());
        self.record_audit(AuditEvent {
            subject: Some("settings".to_owned()),
            purpose: Some(format!("settings: {}", changes.join("; "))),
            approval: Some(if loosens { "master-password" } else { "confirm" }.to_owned()),
            ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Allowed)
        });
        self.publish(&Event::Reloaded);
        Ok(Response::SettingsSet { settings: Box::new(after), changes })
    }

    /// `vault-search`, as the agent answers it: the words may be in the notes and in the
    /// custom fields shown as text too.
    fn search_content(&self, search: &str) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "search its items")?;
        let state = self.state();
        let words: Vec<String> = search.split_whitespace().map(str::to_lowercase).collect();
        let items = state
            .items
            .iter()
            .filter(|item| holds_every_word(item, state.secrets.get(&item.id), &words))
            .cloned()
            .collect();
        Ok(Response::VaultItems { items })
    }

    /// The answer to `vault-items`, or with `trashed` to `vault-trashed`: the items that
    /// match `search`, sorted by name.
    fn items(&self, search: Option<&str>, trashed: bool) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "list its items")?;
        let state = self.state();
        let words: Vec<String> =
            search.unwrap_or_default().split_whitespace().map(str::to_lowercase).collect();
        let listed = if trashed { &state.trash } else { &state.items };
        let mut items: Vec<VaultItem> =
            listed.iter().filter(|item| holds_every_word(item, None, &words)).cloned().collect();
        items.sort_by(|one, other| {
            (one.name.to_lowercase(), &one.id).cmp(&(other.name.to_lowercase(), &other.id))
        });
        // An agent older than events is older than the refusals it lists too. The trash's
        // items come back with a restore, which the listing says nothing of.
        if !self.scenario.without_events && !trashed {
            let refusals = &self.scenario.write_refusals;
            let typed = !self.scenario.without_item_types;
            let database = Self::is_database(&state);
            for item in &mut items {
                let listed = |operation, trash| {
                    listed_refusal(item, operation, trash, refusals, typed, database)
                        .map(|(_, message)| message)
                };
                let (edit, trash) = (listed("vault edit", false), listed("vault rm", true));
                item.edit_refusal = edit;
                item.trash_refusal = trash;
            }
        }
        // An agent older than the writes of cards and identities lists none of their plain
        // fields either.
        if self.scenario.without_events || self.scenario.without_item_types {
            for item in &mut items {
                item.card = None;
                item.identity = None;
            }
        }
        Ok(Response::VaultItems { items })
    }

    fn field(
        &self,
        asked_item: &str,
        asked_field: &str,
        prompt: bool,
    ) -> Result<Response, DaemonError> {
        self.require_state(VaultState::Unlocked, "read a field")?;
        let item = {
            let state = self.state();
            let lowered = asked_item.to_lowercase();
            state
                .items
                .iter()
                .find(|item| item.id == asked_item || item.name.to_lowercase() == lowered)
                .cloned()
        };
        let Some(item) = item else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "unknown-item",
                format!(
                    "(vault item {asked_item:?}): expected an item of the vault | received: none of that id or name"
                ),
            ));
        };
        let Some(spec) = fields_of(item.item_type).iter().find(|spec| spec.name == asked_field)
        else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "unknown-field",
                format!(
                    "(vault item {:?}): expected one of its fields | received: {asked_field:?}",
                    item.name
                ),
            ));
        };
        let stored =
            self.state().secrets.get(&item.id).and_then(|fields| fields.get(asked_field)).cloned();
        let (value, seconds_remaining) = match (spec.source, asked_field) {
            (FieldSource::Subtitle, _) => (item.subtitle.clone(), None),
            (FieldSource::Uris, _) => {
                (Some(item.uris.join("\n")).filter(|uris| !uris.is_empty()), None)
            }
            (FieldSource::Daemon, "totp") => match stored {
                Some(seed) => {
                    let unix = self.scenario.totp_unix_seconds.unwrap_or_else(unix_seconds);
                    let (code, remaining) = made_up_totp(&seed, unix);
                    (Some(code), Some(remaining))
                }
                None => (None, None),
            },
            (FieldSource::Daemon, "password") if self.scenario.generated_items.is_some() => {
                (Some(format!("generated-{}", item.id)), None)
            }
            (FieldSource::Daemon, _) => (stored, None),
        };
        // As the daemon does: a field with nothing in it is refused before any dialog.
        let Some(value) = value else {
            return Err(refusal_for(
                ErrorCode::Failed,
                "field-absent",
                format!(
                    "(vault item {:?}): expected a value in {asked_field} | received: none stored",
                    item.name
                ),
            ));
        };
        // As the daemon decides: its own window needs no dialog for `confirm`, and a
        // request that may not prompt is refused where a dialog would open.
        let gate = self.scenario.gate.as_deref().unwrap_or("confirm");
        let dialog =
            spec.secret && gate != "none" && !(gate == "confirm" && self.scenario.as_window);
        if dialog && !prompt {
            return Err(refusal_for(
                ErrorCode::NotApproved,
                "not-asked",
                "(vault get): expected a field released without a dialog | received: one that needs the dialog, and the request asked for none",
            ));
        }
        // What the log says of this release: names and ids, never the value.
        let reveal = |outcome, reason: Option<&str>, approval: Option<&str>| AuditEvent {
            reason: reason.map(str::to_owned),
            subject: Some(item.name.clone()),
            subject_id: Some(item.id.clone()),
            purpose: Some(asked_field.to_owned()),
            approval: approval.map(str::to_owned),
            ..AuditEvent::new(AuditAction::Reveal, outcome)
        };
        if dialog {
            self.answer_dialog();
            if self.scenario.deny_fields.iter().any(|denied| denied == asked_field) {
                self.record_audit(reveal(AuditOutcome::Denied, Some("user-denied"), None));
                return Err(refusal_for(
                    ErrorCode::NotApproved,
                    "user-denied",
                    "(vault get): expected an approval in the dialog | received: the dialog was denied",
                ));
            }
        }
        if spec.secret {
            let approval = if dialog {
                "confirm"
            } else if gate == "confirm" {
                "window"
            } else {
                "none"
            };
            self.record_audit(reveal(AuditOutcome::Allowed, None, Some(approval)));
        }
        Ok(Response::VaultField(VaultFieldValue {
            item: item.name.clone(),
            item_id: item.id,
            field: asked_field.to_owned(),
            value: SecretText::new(value),
            seconds_remaining,
        }))
    }

    /// Takes the first vault, as an agent whose dialog is approved: the next status has it,
    /// logged out for an account and locked for a database.
    fn set_up_vault(&self, source: &NewVaultSource) -> Result<Response, DaemonError> {
        let (server, kind, state) = match source {
            NewVaultSource::Bitwarden { server, .. } => (server, "bitwarden", "logged-out"),
            NewVaultSource::Keepass { path, .. } => (path, "keepass", "locked"),
        };
        let vault = serde_json::from_value(serde_json::json!({
            "server": server, "kind": kind, "state": state, "ssh_keys": 0
        }))
        .map_err(|error| DaemonError::Failed(format!("(fixture vault): {error}")))?;
        let mut held = self.state();
        if held.status.vault.is_some() {
            return Err(refusal(
                ErrorCode::NotAllowed,
                "(vault): expected an agent without a vault | received: one with a vault"
                    .to_owned(),
            ));
        }
        held.status.vault = Some(vault);
        Ok(Response::VaultSetUp { config_file: held.status.config_file.clone() })
    }

    fn status(&self) -> Response {
        let vault = self.vault_status().ok();
        let state = self.state();
        let mut status = state.status.clone();
        status.uptime_seconds = state.started.elapsed().as_secs();
        status.keys = u32::try_from(state.keys.len()).unwrap_or(u32::MAX);
        status.unlocked_keys = u32::try_from(
            state
                .keys
                .iter()
                .filter(|key| matches!(key.state, SshKeyState::Unlocked { .. }))
                .count(),
        )
        .unwrap_or(u32::MAX);
        status.vault = vault;
        status.window_auto_type |=
            state.settings.as_ref().is_some_and(|saved| saved.window.auto_type == Some(true));
        // What this version supports, unless `status.json` says; an agent older than
        // events is older than the list too.
        if self.scenario.without_events {
            status.capabilities = None;
        } else if status.capabilities.is_none() {
            let mut listed = chaveiro_proto::capabilities();
            if !self.scenario.replaces_window {
                listed.retain(|name| name != Request::ReplaceWindow.name());
            }
            if self.scenario.without_merge {
                listed.retain(|name| name != "vault-merge-preview");
            }
            if self.scenario.without_item_types {
                listed.retain(|name| {
                    !ITEM_TYPE_REQUESTS.contains(&name.as_str())
                        && !QUICK_UNLOCK_REQUESTS.contains(&name.as_str())
                        && !DATABASE_REQUESTS.contains(&name.as_str())
                });
            }
            status.capabilities = Some(listed);
        }
        Response::Status(Box::new(status))
    }
}

/// One subscription to a [`FixtureDaemon`]. It ends when the daemon stops.
struct FixtureEventFeed {
    events: Receiver<Event>,
    window: bool,
}

impl EventFeed for FixtureEventFeed {
    fn is_window(&self) -> bool {
        self.window
    }

    fn next_event(&mut self) -> Result<Option<Event>, DaemonError> {
        Ok(self.events.recv().ok())
    }
}

impl FixtureDaemon {
    /// Fails as a missing agent does, when the scenario has none.
    fn require_agent(&self) -> Result<(), DaemonError> {
        if !self.scenario.absent {
            return Ok(());
        }
        // Where the agent of the fixtures' user, ana, would listen.
        let endpoint = if cfg!(windows) {
            r"\\.\pipe\chaveiro-ana-control"
        } else {
            "/run/user/1000/chaveiro/control.sock"
        };
        Err(DaemonError::NotRunning { endpoint: endpoint.to_owned() })
    }
}

/// The standard fields of a login, by the names `vault-get` takes; any other name the
/// made-up secrets hold is a custom field.
const LOGIN_FIELDS: [&str; 5] = ["username", "uri", "password", "totp", "notes"];

/// A write the fixture was asked for.
enum FixtureWrite<'a> {
    Create(&'a VaultLogin),
    Edit {
        item: &'a str,
        changes: &'a VaultLoginChanges,
    },
    Trash {
        item: &'a str,
    },
    Restore {
        item: &'a str,
    },
    NewKey(&'a VaultNewSshKey),
    /// A new note, card or identity.
    CreateTyped(TypedWrite),
    /// Changes to a note, card or identity.
    EditTyped {
        item: &'a str,
        write: TypedWrite,
    },
}

/// A note, card or identity that a write creates or changes, as the fixture keeps it.
struct TypedWrite {
    item_type: VaultItemType,
    /// A new item's name, or an edit's new one.
    name: Option<String>,
    favorite: Option<bool>,
    /// The folder a new item goes in, or an edit moves it to; empty for none.
    folder: Option<String>,
    /// The values written, by the names the fixture keeps them under: a secret by its
    /// `vault-get` name, any other field by its name in the request. An empty one clears.
    values: Vec<(String, String)>,
    /// The custom fields written, in the request's order.
    fields: Vec<VaultCustomField>,
    /// The custom fields an edit removes, by name.
    remove_fields: Vec<String>,
    /// The order an edit puts the custom fields in, by name.
    field_order: Option<Vec<String>>,
    /// What changes, as the request's `touched` names it.
    touched: Vec<String>,
}

/// The `vault-get` name of an identity's or a card's secret, by its name in the request;
/// any other field keeps its name.
fn kept_name(field: &str) -> String {
    match field {
        "number" => "card-number",
        "code" => "card-code",
        "passport_number" => "passport-number",
        "license_number" => "license-number",
        other => other,
    }
    .to_owned()
}

impl TypedWrite {
    /// The values of `named`, set ones only.
    fn values<'v>(
        named: impl IntoIterator<Item = (&'static str, Option<&'v str>)>,
    ) -> Vec<(String, String)> {
        named
            .into_iter()
            .filter_map(|(name, value)| value.map(|value| (kept_name(name), value.to_owned())))
            .collect()
    }

    fn of_note(note: &VaultNote) -> Self {
        Self {
            item_type: VaultItemType::SecureNote,
            name: Some(note.name.clone()),
            favorite: Some(note.favorite),
            folder: note.folder.clone(),
            values: Self::values([("notes", note.notes.as_ref().map(SecretText::expose))]),
            fields: note.fields.clone(),
            remove_fields: Vec::new(),
            field_order: None,
            touched: Vec::new(),
        }
    }

    fn of_note_changes(changes: &VaultNoteChanges) -> Self {
        Self {
            item_type: VaultItemType::SecureNote,
            name: changes.name.clone(),
            favorite: changes.favorite,
            folder: changes.folder.clone(),
            values: Self::values([("notes", changes.notes.as_ref().map(SecretText::expose))]),
            fields: changes.fields.clone(),
            remove_fields: changes.remove_fields.clone(),
            field_order: changes.field_order.clone(),
            touched: changes.touched(),
        }
    }

    /// The fields of a card, created or changed.
    fn card_values(
        [cardholder, brand, number, month, year, code, notes]: [Option<&str>; 7],
    ) -> Vec<(String, String)> {
        Self::values([
            ("cardholder_name", cardholder),
            ("brand", brand),
            ("number", number),
            ("exp_month", month),
            ("exp_year", year),
            ("code", code),
            ("notes", notes),
        ])
    }

    fn of_card(card: &VaultCard) -> Self {
        Self {
            item_type: VaultItemType::Card,
            name: Some(card.name.clone()),
            favorite: Some(card.favorite),
            folder: card.folder.clone(),
            values: Self::card_values([
                card.cardholder_name.as_deref(),
                card.brand.as_deref(),
                card.number.as_ref().map(SecretText::expose),
                card.exp_month.as_deref(),
                card.exp_year.as_deref(),
                card.code.as_ref().map(SecretText::expose),
                card.notes.as_ref().map(SecretText::expose),
            ]),
            fields: card.fields.clone(),
            remove_fields: Vec::new(),
            field_order: None,
            touched: Vec::new(),
        }
    }

    fn of_card_changes(changes: &VaultCardChanges) -> Self {
        Self {
            item_type: VaultItemType::Card,
            name: changes.name.clone(),
            favorite: changes.favorite,
            folder: changes.folder.clone(),
            values: Self::card_values([
                changes.cardholder_name.as_deref(),
                changes.brand.as_deref(),
                changes.number.as_ref().map(SecretText::expose),
                changes.exp_month.as_deref(),
                changes.exp_year.as_deref(),
                changes.code.as_ref().map(SecretText::expose),
                changes.notes.as_ref().map(SecretText::expose),
            ]),
            fields: changes.fields.clone(),
            remove_fields: changes.remove_fields.clone(),
            field_order: changes.field_order.clone(),
            touched: changes.touched(),
        }
    }

    /// The fields of an identity, then its notes.
    fn identity_values(
        fields: &VaultIdentityFields,
        notes: Option<&SecretText>,
    ) -> Vec<(String, String)> {
        let mut values = Self::values(fields.named());
        values.extend(Self::values([("notes", notes.map(SecretText::expose))]));
        values
    }

    fn of_identity(identity: &VaultIdentity) -> Self {
        Self {
            item_type: VaultItemType::Identity,
            name: Some(identity.name.clone()),
            favorite: Some(identity.favorite),
            folder: identity.folder.clone(),
            values: Self::identity_values(&identity.identity, identity.notes.as_ref()),
            fields: identity.fields.clone(),
            remove_fields: Vec::new(),
            field_order: None,
            touched: Vec::new(),
        }
    }

    fn of_identity_changes(changes: &VaultIdentityChanges) -> Self {
        Self {
            item_type: VaultItemType::Identity,
            name: changes.name.clone(),
            favorite: changes.favorite,
            folder: changes.folder.clone(),
            values: Self::identity_values(&changes.identity, changes.notes.as_ref()),
            fields: changes.fields.clone(),
            remove_fields: changes.remove_fields.clone(),
            field_order: changes.field_order.clone(),
            touched: changes.touched(),
        }
    }

    /// An SSH key item's edit: its policy as the `chaveiro.*` text fields the agent
    /// writes, a reset as the removal of the field of that name.
    fn of_ssh_key_changes(changes: &VaultSshKeyChanges) -> Self {
        Self {
            item_type: VaultItemType::SshKey,
            name: changes.name.clone(),
            favorite: None,
            folder: changes.folder.clone(),
            values: Self::values([("notes", changes.notes.as_ref().map(SecretText::expose))]),
            fields: changes
                .policy
                .settings()
                .into_iter()
                .map(|(setting, value)| VaultCustomField {
                    name: format!("chaveiro.{setting}"),
                    value: SecretText::new(value),
                    hidden: None,
                    kind: None,
                })
                .collect(),
            remove_fields: changes
                .reset_policy
                .iter()
                .map(|setting| format!("chaveiro.{setting}"))
                .collect(),
            field_order: None,
            touched: changes.touched(),
        }
    }
}

/// What a write asks of the custom fields: those it sets, those it removes, and their new
/// order.
struct CustomChanges<'w> {
    fields: &'w [VaultCustomField],
    remove_fields: &'w [String],
    order: Option<&'w [String]>,
}

impl<'w> CustomChanges<'w> {
    /// What `wanted` asks of the custom fields; `None` for a write that has none.
    fn of(wanted: &'w FixtureWrite<'_>) -> Option<Self> {
        match wanted {
            FixtureWrite::Create(login) => {
                Some(Self { fields: &login.fields, remove_fields: &[], order: None })
            }
            FixtureWrite::Edit { changes, .. } => Some(Self {
                fields: &changes.fields,
                remove_fields: &changes.remove_fields,
                order: changes.field_order.as_deref(),
            }),
            FixtureWrite::CreateTyped(write) | FixtureWrite::EditTyped { write, .. } => {
                Some(Self {
                    fields: &write.fields,
                    remove_fields: &write.remove_fields,
                    order: write.field_order.as_deref(),
                })
            }
            FixtureWrite::Trash { .. } | FixtureWrite::Restore { .. } | FixtureWrite::NewKey(_) => {
                None
            }
        }
    }

    /// The names of `listed` once the fields are set and removed, before any new order: a
    /// field of the item keeps its place, and a new one goes after the others.
    fn names_after(&self, listed: &[VaultFieldSummary]) -> Vec<String> {
        let mut names: Vec<String> = listed
            .iter()
            .filter(|field| {
                field.kind == VaultFieldKind::Linked || !self.remove_fields.contains(&field.name)
            })
            .map(|field| field.name.clone())
            .collect();
        for field in self.fields {
            if !names.contains(&field.name) {
                names.push(field.name.clone());
            }
        }
        names
    }
}

/// Refuses, as the agent does before its dialog, an order that does not name each custom
/// field of `item` once the edit is made.
fn check_field_order(
    wanted: &FixtureWrite<'_>,
    item: Option<&VaultItem>,
) -> Result<(), DaemonError> {
    let Some(changes) = CustomChanges::of(wanted) else { return Ok(()) };
    let Some(order) = changes.order else { return Ok(()) };
    let listed = item.and_then(|item| item.custom_fields.as_deref()).unwrap_or_default();
    let mut after = changes.names_after(listed);
    let mut asked = order.to_vec();
    after.sort_unstable();
    asked.sort_unstable();
    if after == asked {
        return Ok(());
    }
    Err(refusal_for(
        ErrorCode::Failed,
        "invalid-item",
        format!(
            "(custom field order): expected the names of the custom fields after the edit, each once, in their new order: {after:?} | received: {order:?}"
        ),
    ))
}

/// Keeps the custom fields a write sets and removes: their values in `secrets`, and their
/// names and kinds in `listed`, in the asked order. A field of the item keeps its kind; a
/// new one takes the asked one, after the others. [`check_field_order`] has checked the
/// order.
fn write_custom_fields(
    listed: &mut Vec<VaultFieldSummary>,
    secrets: &mut HashMap<String, String>,
    changes: &CustomChanges<'_>,
) {
    for name in changes.remove_fields {
        secrets.remove(name);
    }
    listed.retain(|field| {
        field.kind == VaultFieldKind::Linked || !changes.remove_fields.contains(&field.name)
    });
    for field in changes.fields {
        secrets.insert(field.name.clone(), field.value.expose().to_owned());
        if !listed.iter().any(|held| held.name == field.name) {
            listed.push(VaultFieldSummary { name: field.name.clone(), kind: written_kind(field) });
        }
    }
    if let Some(order) = changes.order {
        // For each name in turn, the first field of that name not placed yet.
        let mut left: Vec<Option<VaultFieldSummary>> = listed.drain(..).map(Some).collect();
        for name in order {
            let found =
                left.iter_mut().find(|field| field.as_ref().is_some_and(|f| f.name == *name));
            if let Some(field) = found.and_then(Option::take) {
                listed.push(field);
            }
        }
    }
}

/// The kind of an item in the words of the agent's refusals: "a card".
const fn kind_words(item_type: VaultItemType) -> &'static str {
    match item_type {
        VaultItemType::Login => "a login",
        VaultItemType::SecureNote => "a secure note",
        VaultItemType::Card => "a card",
        VaultItemType::Identity => "an identity",
        VaultItemType::SshKey => "an SSH key",
        _ => "another kind",
    }
}

/// Sets the plain fields `item` lists, from the values the fixture keeps for it, as the
/// agent lists those of a card or an identity. Secrets stay out: the listed types have no
/// field for them.
fn list_plain_fields(item: &mut VaultItem, values: &HashMap<String, String>) {
    let value = |name: &str| values.get(name).filter(|text| !text.is_empty()).cloned();
    match item.item_type {
        VaultItemType::Card => {
            item.card = Some(VaultListedCard {
                cardholder_name: value("cardholder_name"),
                brand: value("brand"),
                exp_month: value("exp_month"),
                exp_year: value("exp_year"),
            });
        }
        VaultItemType::Identity => {
            item.identity = Some(VaultListedIdentity {
                title: value("title"),
                first_name: value("first_name"),
                middle_name: value("middle_name"),
                last_name: value("last_name"),
                username: value("username"),
                company: value("company"),
                email: value("email"),
                phone: value("phone"),
                address1: value("address1"),
                address2: value("address2"),
                address3: value("address3"),
                city: value("city"),
                state: value("state"),
                postal_code: value("postal_code"),
                country: value("country"),
            });
        }
        _ => {}
    }
}

/// The plain fields `item` lists, by the names the fixture keeps them under, to seed its
/// kept values from `items.json`.
fn listed_plain_values(item: &VaultItem) -> Vec<(String, String)> {
    let card = item.card.iter().flat_map(|card| {
        [
            ("cardholder_name", card.cardholder_name.as_deref()),
            ("brand", card.brand.as_deref()),
            ("exp_month", card.exp_month.as_deref()),
            ("exp_year", card.exp_year.as_deref()),
        ]
    });
    let identity = item.identity.iter().flat_map(|identity| identity.named());
    card.chain(identity)
        .filter_map(|(name, value)| value.map(|value| (name.to_owned(), value.to_owned())))
        .collect()
}

/// The subtitle the agent lists a note, card or identity by, from the values the fixture
/// keeps: a card's brand and last digits, an identity's first and last names.
fn typed_subtitle(item_type: VaultItemType, values: &HashMap<String, String>) -> Option<String> {
    let value = |name: &str| values.get(name).map(String::as_str).filter(|text| !text.is_empty());
    match item_type {
        VaultItemType::Card => {
            let digits: Vec<char> = value("card-number")
                .map(|number| number.chars().filter(char::is_ascii_digit).collect())
                .unwrap_or_default();
            let last = digits
                .len()
                .checked_sub(4)
                .and_then(|start| digits.get(start..))
                .map(|tail| format!("*{}", tail.iter().collect::<String>()));
            match (value("brand"), last) {
                (Some(brand), Some(last)) => Some(format!("{brand}, {last}")),
                (Some(brand), None) => Some(brand.to_owned()),
                (None, last) => last,
            }
        }
        VaultItemType::Identity => {
            let names: Vec<&str> =
                [value("first_name"), value("last_name")].into_iter().flatten().collect();
            (!names.is_empty()).then(|| names.join(" "))
        }
        _ => None,
    }
}

impl FixtureWrite<'_> {
    /// The agent's name for it, which its messages start with.
    const fn operation(&self) -> &'static str {
        match self {
            Self::Create(_) | Self::CreateTyped(_) => "vault add",
            Self::Edit { .. } | Self::EditTyped { .. } => "vault edit",
            Self::Trash { .. } => "vault rm",
            Self::Restore { .. } => "vault restore",
            Self::NewKey(VaultNewSshKey { material: SshKeyMaterial::Generate { .. }, .. }) => {
                "ssh new"
            }
            Self::NewKey(_) => "ssh import",
        }
    }

    /// What the audit log records as the purpose.
    fn purpose(&self) -> String {
        let fields;
        let purpose = match self {
            Self::Create(_) => WritePurpose::Create,
            Self::CreateTyped(write) => match write.item_type {
                VaultItemType::SecureNote => WritePurpose::CreateNote,
                VaultItemType::Card => WritePurpose::CreateCard,
                _ => WritePurpose::CreateIdentity,
            },
            Self::Edit { changes, .. } => {
                fields = changes.touched().join(", ");
                WritePurpose::Edit(&fields)
            }
            Self::EditTyped { write, .. } => {
                fields = write.touched.join(", ");
                WritePurpose::Edit(&fields)
            }
            Self::Trash { .. } => WritePurpose::Trash,
            Self::Restore { .. } => WritePurpose::Restore,
            Self::NewKey(_) => WritePurpose::CreateSshKey(None),
        };
        purpose.to_string()
    }

    /// The type of item an edit is for; `None` for any other write.
    const fn edited_type(&self) -> Option<VaultItemType> {
        match self {
            Self::Edit { .. } => Some(VaultItemType::Login),
            Self::EditTyped { write, .. } => Some(write.item_type),
            _ => None,
        }
    }
}

/// Whether an agent that writes notes, cards and identities (`typed`) edits an item of
/// `item_type`.
const fn edited(item_type: VaultItemType, typed: bool) -> bool {
    match item_type {
        VaultItemType::Login => true,
        // An SSH key by its own request, which an account refuses (see `listed_refusal`).
        VaultItemType::SecureNote
        | VaultItemType::Card
        | VaultItemType::Identity
        | VaultItemType::SshKey => typed,
        _ => false,
    }
}

/// Why the agent would refuse `operation` on `item` before its dialog, as it lists it and
/// as a write of it says. An agent that writes notes, cards and identities (`typed`) edits
/// those and logins, each by its own request, and trashes them and SSH keys; an older one
/// changes logins only, though an SSH key item may go to the trash. The scenario names the
/// items the account cannot write. `None` when it would not.
///
/// A `database` edits an SSH key entry's name, notes, folder and policy, unless the
/// scenario gives a reason of its own, which does not send anyone to a web vault. An
/// account refuses that edit, as the agent does, by the item's type.
fn listed_refusal(
    item: &VaultItem,
    operation: &str,
    trash: bool,
    refusals: &HashMap<String, String>,
    typed: bool,
    database: bool,
) -> Option<(&'static str, String)> {
    if database && item.item_type == VaultItemType::SshKey {
        // Its entry may go to the trash.
        return refusals
            .get(&item.id)
            .filter(|_| !trash)
            .map(|reason| ("refused", format!("({operation} {:?}): {reason}", item.name)));
    }
    if typed && !trash && item.item_type == VaultItemType::SshKey {
        return Some((
            "refused",
            format!(
                "({operation} {:?}): (vault write): expected a login, secure note, card or identity item (type 1, 2, 3 or 4) | received: a type 5 item; change it in the web vault",
                item.name
            ),
        ));
    }
    let trashed =
        trash && (item.item_type == VaultItemType::SshKey || edited(item.item_type, typed));
    if !edited(item.item_type, typed) && !trashed {
        // As the agent: a trash names every kind it writes; an edit of a kind it does not
        // edit keeps the refusal a login edit always gave.
        if typed && trash {
            return Some((
                "wrong-type",
                format!(
                    "({operation} {:?}): expected a login, secure note, card, identity or SSH key item | received: {}; change other kinds in the web vault",
                    item.name,
                    kind_words(item.item_type)
                ),
            ));
        }
        return Some((
            "not-a-login",
            format!(
                "({operation} {:?}): expected a login item | received: another kind; edit other kinds in the web vault",
                item.name
            ),
        ));
    }
    refusals.get(&item.id).map(|reason| {
        ("refused", format!("({operation} {:?}): {reason}; change it in the web vault", item.name))
    })
}

/// The policy a new vault key gets: the vault default, with the settings the request
/// gives in its place.
fn new_key_policy(asked: &VaultSshKeyPolicy) -> SshKeyPolicy {
    SshKeyPolicy {
        gate: asked.gate.clone().unwrap_or_else(|| "confirm".to_owned()),
        retain: asked.retain.clone().unwrap_or_else(|| "session".to_owned()),
        max_retain: asked.max_retain.clone().unwrap_or_else(|| "session".to_owned()),
        relock_on: asked.relock_on.clone().unwrap_or_else(|| {
            chaveiro_core::policy::RelockEvent::defaults().iter().map(ToString::to_string).collect()
        }),
        origins: asked.origins.clone().unwrap_or_else(|| vec!["local".to_owned()]),
        gui_only: asked.prompt.as_deref() == Some("gui-only"),
        burst: asked.burst.unwrap_or(true),
        sign_session: asked.sign_session.clone().unwrap_or_else(|| "off".to_owned()),
    }
}

/// Refuses, as the agent does before its dialog, a checkbox given a value other than
/// `true` or `false`: a new field asked as one, or a field of `item` that is one. The
/// value is not named back.
fn check_checkboxes(
    wanted: &FixtureWrite<'_>,
    item: Option<&VaultItem>,
) -> Result<(), DaemonError> {
    let Some(CustomChanges { fields, .. }) = CustomChanges::of(wanted) else { return Ok(()) };
    let listed = item.and_then(|item| item.custom_fields.as_ref());
    for field in fields {
        let held = listed
            .and_then(|listed| listed.iter().find(|held| held.name == field.name))
            .map(|held| held.kind);
        let checkbox = held.or(field.kind) == Some(VaultFieldKind::Boolean);
        if checkbox && !matches!(field.value.expose(), "true" | "false") {
            return Err(refusal_for(
                ErrorCode::Failed,
                "invalid-item",
                format!(
                    "(field {:?}): expected true or false for a checkbox | received: another value",
                    field.name
                ),
            ));
        }
    }
    Ok(())
}

/// The custom fields a login holds, by the kinds its fields were written with: what the
/// list says of them. A field the scenario's secrets hold and no write named is text.
fn written_kind(field: &VaultCustomField) -> VaultFieldKind {
    match (field.kind, field.hidden) {
        (Some(kind), _) => kind,
        (None, Some(true)) => VaultFieldKind::Hidden,
        (None, _) => VaultFieldKind::Text,
    }
}

/// `rules` as the generator takes them.
fn generator_rules(rules: &PasswordRules) -> chaveiro_passgen::PasswordRules {
    chaveiro_passgen::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    }
}

/// The value a write stores for a secret or a text: an empty one is none.
fn stored(value: &str) -> Option<String> {
    Some(value).filter(|value| !value.is_empty()).map(str::to_owned)
}

impl FixtureDaemon {
    /// A password made by the generator the agent uses, from the system's RNG.
    fn generate(rules: &PasswordRules) -> Result<Response, DaemonError> {
        let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
        chaveiro_passgen::generate_password(&generator_rules(rules), &mut rng)
            .map(|password| Response::GeneratedPassword {
                password: SecretText::new(password.as_str().to_owned()),
            })
            .map_err(|error| refusal(ErrorCode::Failed, error.to_string()))
    }

    /// The item a write names, by id or by name in any case, as the agent finds it: in the
    /// trash for a restore, among the vault's items for any other write.
    fn find_written(
        &self,
        asked: &str,
        operation: &str,
        in_trash: bool,
    ) -> Result<VaultItem, DaemonError> {
        let state = self.state();
        let lowered = asked.to_lowercase();
        let searched = if in_trash { &state.trash } else { &state.items };
        let found: Vec<&VaultItem> = searched
            .iter()
            .filter(|item| item.id == asked || item.name.to_lowercase() == lowered)
            .collect();
        match found.as_slice() {
            [item] => Ok((*item).clone()),
            [] => Err(refusal_for(
                ErrorCode::Failed,
                "unknown-item",
                format!(
                    "({operation} {asked:?}): expected an item of the vault | received: none of that id or name; `chaveiro vault sync` shows what is left"
                ),
            )),
            _ => Err(refusal_for(
                ErrorCode::Failed,
                "ambiguous-item",
                format!(
                    "({operation} {asked:?}): expected one item | received: {} of that name; name it by id",
                    found.len()
                ),
            )),
        }
    }

    /// Refuses, as the agent does before its dialog, what it would never write.
    fn check_written(
        &self,
        item: &VaultItem,
        wanted: &FixtureWrite<'_>,
    ) -> Result<(), DaemonError> {
        let operation = wanted.operation();
        // A restore brings back whatever went to the trash; only the account refuses it.
        let trash = matches!(wanted, FixtureWrite::Trash { .. } | FixtureWrite::Restore { .. });
        let typed = !self.scenario.without_item_types;
        // An edit by the request of another kind than the item's is refused as the agent
        // refuses it, pointing at the request of the item's own kind.
        if let Some(asked) = wanted.edited_type()
            && asked != item.item_type
            && edited(item.item_type, typed)
        {
            let reason = if asked == VaultItemType::Login { "not-a-login" } else { "wrong-type" };
            return Err(refusal_for(
                ErrorCode::Failed,
                reason,
                format!(
                    "({operation} {:?}): expected {} item | received: {}; edit it with the options of its type",
                    item.name,
                    kind_words(asked),
                    kind_words(item.item_type)
                ),
            ));
        }
        // What the list says is what a write refuses; a kind is refused before the name.
        let listed = listed_refusal(
            item,
            operation,
            trash,
            &self.scenario.write_refusals,
            typed,
            Self::is_database(&self.state()),
        );
        if let Some((reason @ ("not-a-login" | "wrong-type"), message)) = &listed {
            return Err(refusal_for(ErrorCode::Failed, reason, message.clone()));
        }
        if item.name.is_empty() {
            return Err(refusal_for(
                ErrorCode::Failed,
                "refused",
                format!(
                    "({operation} {:?}): expected an item that reads back as stored | received: one that did not decrypt; change it in the web vault",
                    item.id
                ),
            ));
        }
        if let Some((reason, message)) = listed {
            return Err(refusal_for(ErrorCode::Failed, reason, message));
        }
        let edit = match wanted {
            FixtureWrite::Edit { changes, .. } => {
                Some((changes.touched(), changes.name.as_deref()))
            }
            FixtureWrite::EditTyped { write, .. } => {
                Some((write.touched.clone(), write.name.as_deref()))
            }
            _ => None,
        };
        if let Some((touched, new_name)) = edit {
            if touched.is_empty() {
                return Err(refusal_for(
                    ErrorCode::Failed,
                    "nothing-to-change",
                    format!(
                        "({operation} {:?}): expected at least one field to change | received: none",
                        item.name
                    ),
                ));
            }
            if new_name.is_some_and(|name| name.trim().is_empty()) {
                return Err(refusal_for(
                    ErrorCode::Failed,
                    "invalid-item",
                    format!(
                        "({operation} {:?}): expected a new name | received: an empty one",
                        item.name
                    ),
                ));
            }
        }
        Ok(())
    }

    /// The dialog of a write, as the scenario answers it: the agent's refusal when it
    /// was denied. A request withdrawn while the dialog is up ends it, as the agent's
    /// dialog closes when its client hangs up.
    fn ask_about_write(
        &self,
        wanted: &FixtureWrite<'_>,
        name: &str,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<(), DaemonError> {
        self.ask_in_dialog(wanted.operation(), &wanted.purpose(), name, withdrawal)
    }

    /// The dialog of the write `operation`, which the audit log records as `purpose` when
    /// the scenario denies it, about the subject `name`.
    fn ask_in_dialog(
        &self,
        operation: &str,
        purpose: &str,
        name: &str,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<(), DaemonError> {
        const LOOK_EVERY: Duration = Duration::from_millis(20);
        let answered_at = Instant::now() + Duration::from_millis(self.scenario.dialog_ms);
        while Instant::now() < answered_at {
            if withdrawal.is_some_and(Withdrawal::is_withdrawn) {
                return Err(refusal_for(
                    ErrorCode::NotApproved,
                    "cancelled",
                    format!(
                        "({operation}): expected an approval in the dialog | received: the request was withdrawn"
                    ),
                ));
            }
            thread::sleep(LOOK_EVERY.min(answered_at.saturating_duration_since(Instant::now())));
        }
        let answer = {
            let mut state = self.state();
            let answer = self.scenario.write_answers.get(state.write_dialogs).cloned();
            state.write_dialogs += 1;
            answer
        };
        if answer.as_deref() != Some("deny") {
            return Ok(());
        }
        self.record_audit(AuditEvent {
            subject: Some(name.to_owned()),
            purpose: Some(purpose.to_owned()),
            reason: Some("user-denied".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Denied)
        });
        Err(refusal_for(
            ErrorCode::NotApproved,
            "user-denied",
            format!(
                "({operation}): expected an approval in the dialog | received: the dialog was denied"
            ),
        ))
    }

    /// Carries out a write as the agent does: refusals first, then the dialog, then the
    /// change to the vault held in memory, which the next `vault-items` lists.
    fn write(
        &self,
        wanted: &FixtureWrite<'_>,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let operation = wanted.operation();
        let vault = self.vault_status()?;
        match vault.state {
            VaultState::Unlocked => {}
            VaultState::Locked => {
                return Err(refusal_for(
                    ErrorCode::VaultLocked,
                    "vault-locked",
                    format!(
                        "(vault {}): expected an unlocked vault to write to it | received: locked; `chaveiro vault unlock` first",
                        vault.server
                    ),
                ));
            }
            VaultState::LoggedOut => {
                return Err(refusal_for(
                    ErrorCode::VaultLoggedOut,
                    "logged-out",
                    format!(
                        "(vault {}): expected an account on this device to write to it | received: none; `chaveiro vault login` first",
                        vault.server
                    ),
                ));
            }
        }
        let new_name = match wanted {
            FixtureWrite::Create(login) => Some((login.name.as_str(), VaultItemType::Login)),
            FixtureWrite::CreateTyped(write) => {
                Some((write.name.as_deref().unwrap_or_default(), write.item_type))
            }
            _ => None,
        };
        let found = match wanted {
            FixtureWrite::Create(_) | FixtureWrite::CreateTyped(_) => {
                if let Some((name, item_type)) = new_name
                    && name.trim().is_empty()
                {
                    return Err(refusal_for(
                        ErrorCode::Failed,
                        "invalid-item",
                        format!(
                            "(item name): expected a name for the new {} | received: an empty one",
                            kind_words(item_type)
                                .trim_start_matches("an ")
                                .trim_start_matches("a ")
                        ),
                    ));
                }
                None
            }
            FixtureWrite::Edit { item, .. }
            | FixtureWrite::EditTyped { item, .. }
            | FixtureWrite::Trash { item }
            | FixtureWrite::Restore { item } => {
                let in_trash = matches!(wanted, FixtureWrite::Restore { .. });
                let found = self.find_written(item, operation, in_trash)?;
                self.check_written(&found, wanted)?;
                Some(found)
            }
            FixtureWrite::NewKey(key) => return self.create_key(key, withdrawal),
        };
        check_checkboxes(wanted, found.as_ref())?;
        check_field_order(wanted, found.as_ref())?;
        let name = match (new_name, &found) {
            (Some((name, _)), _) => name.to_owned(),
            (None, Some(item)) => item.name.clone(),
            (None, None) => String::new(),
        };
        self.ask_about_write(wanted, &name, withdrawal)?;
        if let (FixtureWrite::Edit { .. } | FixtureWrite::EditTyped { .. }, Some(item)) =
            (wanted, &found)
            && self.scenario.write_conflicts.contains(&item.id)
        {
            self.record_audit(AuditEvent {
                subject: Some(name.clone()),
                subject_id: Some(item.id.clone()),
                purpose: Some(wanted.purpose()),
                reason: Some("conflict".to_owned()),
                approval: Some("confirm".to_owned()),
                ..AuditEvent::new(AuditAction::Write, AuditOutcome::Failed)
            });
            return Err(refusal_for(
                ErrorCode::Failed,
                "conflict",
                format!(
                    "({operation}): expected the item as this device last saw it | received: a newer one on the server; `chaveiro vault sync` brings the newer item, then run the command again"
                ),
            ));
        }
        // As the agent does for a database with no recycle bin: the item goes, nothing is
        // kept to restore, and the log says `delete`.
        let deletes_for_good =
            self.scenario.trash_deletes_for_good && matches!(wanted, FixtureWrite::Trash { .. });
        let (item_name, item_id) = {
            let mut state = self.state();
            match (wanted, found) {
                (FixtureWrite::Create(login), _) => {
                    state.created += 1;
                    let id = format!(
                        "c0ffee{:02x}-0000-4000-8000-{:012x}",
                        state.created, state.created
                    );
                    let mut item = VaultItem {
                        subtitle: login.username.as_deref().and_then(stored),
                        uris: login.uris.iter().filter(|uri| !uri.is_empty()).cloned().collect(),
                        favorite: login.favorite,
                        folder: login.folder.clone().filter(|folder| !folder.is_empty()),
                        custom_fields: Some(
                            login
                                .fields
                                .iter()
                                .map(|field| VaultFieldSummary {
                                    name: field.name.clone(),
                                    kind: written_kind(field),
                                })
                                .collect(),
                        ),
                        ..bare_item(&id, &login.name, VaultItemType::Login)
                    };
                    let mut secrets = HashMap::new();
                    for (field, value) in [
                        ("password", &login.password),
                        ("totp", &login.totp),
                        ("notes", &login.notes),
                    ] {
                        if let Some(value) = value.as_ref().and_then(|value| stored(value.expose()))
                        {
                            secrets.insert(field.to_owned(), value);
                        }
                    }
                    for field in &login.fields {
                        secrets.insert(field.name.clone(), field.value.expose().to_owned());
                    }
                    item.filled_fields = Some(listed_fields(&item, &secrets));
                    state.secrets.insert(id.clone(), secrets);
                    state.items.push(item);
                    (login.name.clone(), id)
                }
                (FixtureWrite::Edit { changes, .. }, Some(found)) => {
                    let id = found.id.clone();
                    let mut secrets = state.secrets.remove(&id).unwrap_or_default();
                    let mut set_secret = |field: &str, value: Option<&SecretText>| {
                        if let Some(value) = value {
                            match stored(value.expose()) {
                                Some(value) => secrets.insert(field.to_owned(), value),
                                None => secrets.remove(field),
                            };
                        }
                    };
                    set_secret("password", changes.password.as_ref());
                    set_secret("totp", changes.totp.as_ref());
                    set_secret("notes", changes.notes.as_ref());
                    let mut name = found.name.clone();
                    if let Some(held) = state.items.iter_mut().find(|held| held.id == id) {
                        if let Some(new) = &changes.name {
                            held.name.clone_from(new);
                        }
                        if let Some(username) = &changes.username {
                            held.subtitle = stored(username);
                        }
                        if let Some(uris) = &changes.uris {
                            held.uris =
                                uris.iter().filter(|uri| !uri.is_empty()).cloned().collect();
                        }
                        if let Some(favorite) = changes.favorite {
                            held.favorite = favorite;
                        }
                        if let Some(folder) = &changes.folder {
                            held.folder = Some(folder.clone()).filter(|folder| !folder.is_empty());
                        }
                        if let Some(custom) = CustomChanges::of(wanted) {
                            write_custom_fields(
                                held.custom_fields.get_or_insert_with(Vec::new),
                                &mut secrets,
                                &custom,
                            );
                        }
                        held.filled_fields = Some(listed_fields(held, &secrets));
                        name.clone_from(&held.name);
                    }
                    state.secrets.insert(id.clone(), secrets);
                    (name, id)
                }
                // The trash keeps the item and its values, for a restore.
                (FixtureWrite::Trash { .. }, Some(found)) => {
                    if let Some(at) = state.items.iter().position(|held| held.id == found.id) {
                        let trashed = state.items.remove(at);
                        if !deletes_for_good {
                            state.trash.push(trashed);
                        }
                    }
                    (found.name, found.id)
                }
                (FixtureWrite::Restore { .. }, Some(found)) => {
                    if let Some(at) = state.trash.iter().position(|held| held.id == found.id) {
                        let restored = state.trash.remove(at);
                        state.items.push(restored);
                    }
                    (found.name, found.id)
                }
                (FixtureWrite::CreateTyped(write), _) => {
                    state.created += 1;
                    let id = format!(
                        "c0ffee{:02x}-0000-4000-8000-{:012x}",
                        state.created, state.created
                    );
                    let mut values: HashMap<String, String> = write
                        .values
                        .iter()
                        .filter(|(_, value)| !value.is_empty())
                        .cloned()
                        .collect();
                    let mut custom = Vec::new();
                    if let Some(changes) = CustomChanges::of(wanted) {
                        write_custom_fields(&mut custom, &mut values, &changes);
                    }
                    let mut item = VaultItem {
                        subtitle: typed_subtitle(write.item_type, &values),
                        favorite: write.favorite.unwrap_or(false),
                        folder: write.folder.clone().filter(|folder| !folder.is_empty()),
                        custom_fields: Some(custom),
                        ..bare_item(&id, &name, write.item_type)
                    };
                    item.filled_fields = Some(filled_with_custom(&item, &values));
                    list_plain_fields(&mut item, &values);
                    state.secrets.insert(id.clone(), values);
                    state.items.push(item);
                    (name.clone(), id)
                }
                (FixtureWrite::EditTyped { write, .. }, Some(found)) => {
                    let id = found.id.clone();
                    let mut values = state.secrets.remove(&id).unwrap_or_default();
                    for (field, value) in &write.values {
                        if value.is_empty() {
                            values.remove(field);
                        } else {
                            values.insert(field.clone(), value.clone());
                        }
                    }
                    let mut name = found.name.clone();
                    if let Some(held) = state.items.iter_mut().find(|held| held.id == id) {
                        if let Some(new) = &write.name {
                            held.name.clone_from(new);
                        }
                        if let Some(favorite) = write.favorite {
                            held.favorite = favorite;
                        }
                        if let Some(folder) = &write.folder {
                            held.folder = Some(folder.clone()).filter(|folder| !folder.is_empty());
                        }
                        // Items of `items.json` keep their subtitle until a write gives
                        // what it is made of: the fixture holds no brand or names for them.
                        if let Some(subtitle) = typed_subtitle(held.item_type, &values) {
                            held.subtitle = Some(subtitle);
                        }
                        if let Some(custom) = CustomChanges::of(wanted) {
                            write_custom_fields(
                                held.custom_fields.get_or_insert_with(Vec::new),
                                &mut values,
                                &custom,
                            );
                        }
                        held.filled_fields = Some(filled_with_custom(held, &values));
                        list_plain_fields(held, &values);
                        name.clone_from(&held.name);
                    }
                    state.secrets.insert(id.clone(), values);
                    (name, id)
                }
                // Not reached: a new key returned above, and an edit or a trash found its item.
                _ => (name.clone(), String::new()),
            }
        };
        self.publish_vault(VaultChange::Replaced);
        self.record_audit(AuditEvent {
            subject: Some(item_name.clone()),
            subject_id: Some(item_id.clone()),
            purpose: Some(if deletes_for_good {
                WritePurpose::Delete.to_string()
            } else {
                wanted.purpose()
            }),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultWritten(VaultWritten {
            item: item_name,
            item_id,
            sync_problem: self.scenario.sync_problem.clone(),
            deleted_for_good: deletes_for_good,
        }))
    }

    /// Records the write `purpose` of `subject` as failed after its dialog, and gives the
    /// agent's refusal when the database changed under it.
    fn database_conflict(
        &self,
        operation: &str,
        subject: String,
        subject_id: Option<String>,
        purpose: &str,
    ) -> DaemonError {
        self.record_audit(AuditEvent {
            subject: Some(subject),
            subject_id,
            purpose: Some(purpose.to_owned()),
            reason: Some("conflict".to_owned()),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Failed)
        });
        refusal_for(
            ErrorCode::Failed,
            "conflict",
            format!(
                "({operation}): expected the database as this device last read it | received: \
                 a newer one; nothing was written; `chaveiro vault sync` brings the newer one, \
                 then run the command again"
            ),
        )
    }
}

/// The passphrase of the encrypted key fixtures of `chaveiro-ssh`, which the fixture takes
/// for any key file it is sent.
const FIXTURE_PASSPHRASE: &str = "correct horse battery staple";

/// A key the fixture stands in with: the window holds no key parser, and the fixture needs
/// none, only a public key line and a fingerprint that stay the same for the same input.
struct FakeKey {
    public_key: String,
    fingerprint: String,
}

impl FakeKey {
    /// The key of `seed`, shaped as an Ed25519 public key line.
    fn of_seed(seed: u64) -> Self {
        Self {
            public_key: format!("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI{seed:043x}"),
            fingerprint: format!("SHA256:fixture{seed:016x}"),
        }
    }

    /// The key of a private key text: the same text gives the same key.
    fn of_text(text: &str) -> Self {
        use std::hash::{Hash as _, Hasher as _};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        text.hash(&mut hasher);
        Self::of_seed(hasher.finish())
    }

    /// The `count`th key the fixture generates.
    fn generated(count: usize) -> Self {
        Self::of_seed(u64::try_from(count).unwrap_or(u64::MAX).wrapping_add(1))
    }

    fn public_key(&self) -> &str {
        &self.public_key
    }

    fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    #[expect(clippy::unused_self, reason = "read as the agent's key is")]
    const fn algorithm(&self) -> &'static str {
        "ED25519"
    }
}

impl FixtureDaemon {
    /// Makes a new vault SSH key as the agent does: refusals first, then the dialog, then
    /// the item and the key the agent serves. A generated key is made only once approved;
    /// a key file sent whole is "decrypted" before the dialog, so a wrong passphrase opens
    /// none.
    fn create_key(
        &self,
        key: &VaultNewSshKey,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        let wanted = FixtureWrite::NewKey(key);
        let operation = wanted.operation();
        let failed =
            |reason: &str, message: String| refusal_for(ErrorCode::Failed, reason, message);
        // A key file sent whole names itself after its file; the fixture reads no comment.
        let name = match &key.material {
            SshKeyMaterial::ImportFile { file_name: Some(file_name), .. }
                if key.name.trim().is_empty() =>
            {
                file_name.clone()
            }
            _ => key.name.clone(),
        };
        if name.trim().is_empty() {
            return Err(failed(
                "invalid-item",
                format!("({operation}): expected a name for the new key | received: an empty one"),
            ));
        }
        if self.state().keys.iter().any(|held| held.name == name) {
            return Err(failed(
                "name-taken",
                format!(
                    "({operation} {name:?}): expected a name no other key has | received: one a \
                     served key has"
                ),
            ));
        }
        let imported = match &key.material {
            SshKeyMaterial::Import { private_key } => Some(FakeKey::of_text(private_key.expose())),
            SshKeyMaterial::ImportFile { contents, passphrase, .. } => {
                // Decrypted before the dialog, as the agent does: a wrong passphrase opens
                // none. The fixture takes the passphrase of the `chaveiro-ssh` key fixtures.
                if passphrase.as_ref().is_some_and(|typed| typed.expose() != FIXTURE_PASSPHRASE) {
                    return Err(refusal_for(
                        ErrorCode::WrongPassphrase,
                        "wrong-passphrase",
                        format!(
                            "({operation}): expected the passphrase of the key file | received: \
                             one that does not decrypt it; nothing was saved"
                        ),
                    ));
                }
                Some(FakeKey::of_text(contents.expose()))
            }
            SshKeyMaterial::Generate { algorithm } if algorithm == "ed25519" => None,
            SshKeyMaterial::Generate { algorithm } => {
                return Err(failed(
                    "invalid-key",
                    format!(
                        "({operation}): expected the algorithm ed25519 | received: {algorithm:?}"
                    ),
                ));
            }
        };
        self.ask_about_write(&wanted, &name, withdrawal)?;
        let made = imported.unwrap_or_else(|| FakeKey::generated(self.state().created));
        // The same key served from a file stays the one served, as the agent decides.
        let key_body = |line: &str| line.split_whitespace().nth(1).map(str::to_owned);
        let same = {
            let state = self.state();
            state
                .keys
                .iter()
                .find(|held| key_body(&held.public_key) == key_body(made.public_key()))
                .map(|held| held.name.clone())
        };
        let item_id = {
            let mut state = self.state();
            state.created += 1;
            let id = format!("c0ffee{:02x}-0000-4000-8000-{:012x}", state.created, state.created);
            state.items.push(VaultItem {
                subtitle: Some(made.fingerprint().to_owned()),
                favorite: key.favorite,
                folder: key.folder.clone().filter(|folder| !folder.is_empty()),
                filled_fields: Some(vec!["public-key".to_owned()]),
                ..bare_item(&id, &name, VaultItemType::SshKey)
            });
            let mut held = HashMap::new();
            held.insert("public-key".to_owned(), made.public_key().to_owned());
            state.secrets.insert(id.clone(), held);
            // Served once on this device: after a sync that went through.
            if same.is_none() && self.scenario.sync_problem.is_none() {
                let policy = new_key_policy(&key.policy);
                state.carried.insert(name.clone(), policy.clone());
                state.keys.push(SshKey {
                    name: name.clone(),
                    fingerprint: made.fingerprint().to_owned(),
                    algorithm: made.algorithm().to_owned(),
                    public_key: made.public_key().to_owned(),
                    source: SshKeySource::Vault,
                    state: SshKeyState::Locked,
                    passphrase: Some(false),
                    policy,
                    policy_edit: None,
                    certificate: None,
                });
            }
            id
        };
        self.publish_vault(VaultChange::Replaced);
        self.publish(&Event::SshKeys);
        self.record_audit(AuditEvent {
            subject: Some(name.clone()),
            subject_id: Some(item_id.clone()),
            purpose: Some(WritePurpose::CreateSshKey(Some(made.fingerprint())).to_string()),
            approval: Some("confirm".to_owned()),
            ..AuditEvent::new(AuditAction::Write, AuditOutcome::Allowed)
        });
        Ok(Response::VaultSshKeyCreated(VaultSshKeyCreated {
            item: name.clone(),
            item_id,
            public_key: made.public_key().to_owned(),
            fingerprint: made.fingerprint().to_owned(),
            algorithm: made.algorithm().to_owned(),
            sync_problem: self.scenario.sync_problem.clone(),
            served: same.is_none() && self.scenario.sync_problem.is_none(),
            not_served: match (&same, &self.scenario.sync_problem) {
                (Some(name), _) => Some(format!("the same key as key {name:?}, which is served")),
                (None, Some(_)) => Some("the sync after the write did not go through".to_owned()),
                (None, None) => None,
            },
        }))
    }
}

/// The fields of a login that hold a value, as `vault-items` lists them: the standard
/// ones in order, then the custom fields by name.
fn listed_fields(item: &VaultItem, secrets: &HashMap<String, String>) -> Vec<String> {
    let mut filled = filled_fields_of(item, Some(secrets));
    let mut custom: Vec<&String> =
        secrets.keys().filter(|name| !LOGIN_FIELDS.contains(&name.as_str())).collect();
    custom.sort();
    filled.extend(custom.into_iter().cloned());
    filled
}

impl Daemon for FixtureDaemon {
    fn watch(&self) -> Result<Box<dyn EventFeed>, DaemonError> {
        self.require_agent()?;
        if self.scenario.without_events {
            return Err(refusal(
                ErrorCode::UnknownRequest,
                "(control request): expected one this daemon knows | received: \"watch\"",
            ));
        }
        let (sender, events) = mpsc::channel();
        self.state().subscribers.push(sender);
        Ok(Box::new(FixtureEventFeed { events, window: self.scenario.as_window }))
    }

    fn call(&self, request: &Request) -> Result<Response, DaemonError> {
        self.answer(request, None)
    }

    // The fixture serves one vault, which a named request means too.
    fn call_withdrawable(
        &self,
        _vault: Option<&str>,
        request: &Request,
        withdrawal: &Withdrawal,
    ) -> Result<Response, DaemonError> {
        self.answer(request, Some(withdrawal))
    }
}

impl FixtureDaemon {
    /// The refusal the daemon gives a request its vault's source cannot do, in the words and
    /// with the reasons of the agent's own: `unsupported-by-vault` for a login, a logout, a
    /// sync and quick unlock, `read-only-vault` for a write, whatever the state of the vault.
    /// `None` for a request the source takes. The window offers none of these for such a
    /// source, so a scenario that reaches one has found a control that should be absent.
    fn refused_by_source(&self, request: &Request) -> Option<DaemonError> {
        let vault = self.state().status.vault.clone()?;
        let refused = |operation: chaveiro_proto::SourceOperation| {
            Some(DaemonError::Refused(operation.refusal(&vault.server, vault.kind)))
        };
        match request {
            Request::VaultLogin { .. }
            | Request::VaultLoginApiKey { .. }
            | Request::VaultLoginSso { .. }
                if !vault.supports.login =>
            {
                refused(chaveiro_proto::SourceOperation::LogIn)
            }
            Request::VaultLogout if !vault.supports.login => {
                refused(chaveiro_proto::SourceOperation::LogOut)
            }
            Request::VaultSync if !vault.supports.sync => {
                refused(chaveiro_proto::SourceOperation::Sync)
            }
            Request::VaultQuickUnlockEnable if !vault.supports.quick_unlock => {
                refused(chaveiro_proto::SourceOperation::TurnQuickUnlockOn)
            }
            Request::VaultCreateLogin { .. }
            | Request::VaultEditLogin { .. }
            | Request::VaultTrash { .. }
            | Request::VaultCreateSshKey { .. }
            | Request::VaultCreateNote { .. }
            | Request::VaultEditNote { .. }
            | Request::VaultCreateCard { .. }
            | Request::VaultEditCard { .. }
            | Request::VaultCreateIdentity { .. }
            | Request::VaultEditIdentity { .. }
            | Request::VaultEditSshKey { .. }
            | Request::VaultRestore { .. }
            | Request::VaultCreateInCollections { .. }
            | Request::VaultFolderCreate { .. }
            | Request::VaultFolderRename { .. }
            | Request::VaultFolderMove { .. }
            | Request::VaultFolderRemove { .. }
            | Request::VaultFolderRestore { .. }
            | Request::VaultHistoryRestore { .. }
            | Request::VaultHistoryRemove { .. }
            | Request::VaultTrashEmpty
            | Request::VaultDelete { .. }
            | Request::VaultKeepassSettingsSet { .. }
                if !vault.supports.write =>
            {
                refused(chaveiro_proto::SourceOperation::Write)
            }
            _ => None,
        }
    }

    /// The answer to `request`; a write's dialog ends early once `withdrawal` says so.
    fn answer(
        &self,
        request: &Request,
        withdrawal: Option<&Withdrawal>,
    ) -> Result<Response, DaemonError> {
        self.require_agent()?;
        if let Some(refused) = self.refused_by_source(request) {
            return Err(refused);
        }
        match request {
            Request::Status => Ok(self.status()),
            Request::SshKeys => {
                let mut keys = self.state().keys.clone();
                if self.scenario.without_events {
                    // Older than the fields: it says nothing of a passphrase or of editing.
                    for key in &mut keys {
                        key.passphrase = None;
                        key.policy_edit = None;
                    }
                } else {
                    for key in &mut keys {
                        key.policy_edit = Some(self.policy_edit_of(key));
                    }
                }
                Ok(Response::SshKeys { keys })
            }
            Request::SshLock { key } => self.lock_keys(key.as_deref()),
            Request::SshUnlock { key, .. } => self.unlock_key(key),
            Request::Reload => {
                let keys = u32::try_from(self.state().keys.len()).unwrap_or(u32::MAX);
                self.publish(&Event::Reloaded);
                Ok(Response::Reloaded { keys, problems: Vec::new() })
            }
            Request::Settings | Request::SettingsSet { .. } if self.scenario.without_events => {
                Err(unknown_request(request.name()))
            }
            Request::Settings => Ok(Response::Settings(Box::new(self.settings()))),
            Request::SettingsSet { settings } => self.set_settings(settings),
            Request::AuditTail { limit } => Ok(self.audit_tail(*limit)),
            // The fixture's records are made, not written in a chain: nothing to break.
            Request::AuditVerify => Ok(Response::AuditChain { breaks: Vec::new() }),
            Request::VaultStatus => self.vault_status().map(Response::Vault),
            Request::VaultUnlock => self.unlock(),
            Request::VaultLock => {
                let vault = self.require_state(VaultState::Locked, "lock")?;
                let was_unlocked = vault.state == VaultState::Unlocked;
                self.set_vault(|vault, _| vault.state = VaultState::Locked);
                self.publish_vault(VaultChange::Locked);
                if was_unlocked {
                    self.record_audit(AuditEvent {
                        reason: Some("user".to_owned()),
                        subject: vault.account,
                        ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
                    });
                }
                self.vault_status().map(Response::Vault)
            }
            Request::VaultLogin { email, .. } => {
                self.set_vault(|vault, _| vault.login_method = Some(VaultLoginMethod::Password));
                self.login(email.as_deref())
            }
            // The browser names the account: the fixture's own.
            Request::VaultLoginSso { .. } => {
                self.set_vault(|vault, _| vault.login_method = Some(VaultLoginMethod::Password));
                self.login(None)
            }
            // The key names the account: the fixture's own.
            Request::VaultLoginApiKey { .. } => {
                self.set_vault(|vault, _| vault.login_method = Some(VaultLoginMethod::ApiKey));
                self.login(None)
            }
            Request::VaultLogout => {
                self.set_vault(|vault, synced_at| {
                    vault.state = VaultState::LoggedOut;
                    vault.account = None;
                    vault.login_method = None;
                    *synced_at = None;
                });
                self.publish_vault(VaultChange::Replaced);
                self.vault_status().map(Response::Vault)
            }
            Request::VaultSync => self.sync(),
            Request::VaultQuickUnlockStatus
            | Request::VaultQuickUnlockEnable
            | Request::VaultQuickUnlockDisable
                if self.older_than_quick_unlock() =>
            {
                Err(unknown_request(request.name()))
            }
            Request::VaultQuickUnlockStatus => self.quick_unlock_status(),
            Request::VaultQuickUnlockEnable => self.enable_quick_unlock(),
            Request::VaultQuickUnlockDisable => self.disable_quick_unlock(),
            Request::VaultItems { search, .. } => self.items(search.as_deref(), false),
            Request::VaultSearch { search, .. } => self.search_content(search),
            Request::VaultGet { item, field, prompt } => self.field(item, field, *prompt),
            Request::Stop => {
                // The daemon says it ends, then its connections close.
                self.publish(&Event::Stopping);
                self.state().subscribers.clear();
                Ok(Response::Stopping)
            }
            // The window asking is the only window a fixture has: it comes to the front.
            Request::OpenWindow => {
                if self.scenario.as_window {
                    self.publish(&Event::Raise);
                }
                Ok(Response::WindowOpened { already: true })
            }
            Request::ReplaceWindow if self.scenario.replaces_window && self.scenario.as_window => {
                Ok(Response::WindowReplaced)
            }
            Request::ReplaceWindow if self.scenario.replaces_window => Err(refusal(
                ErrorCode::NotAllowed,
                "(replace-window): expected a request from the agent's window | received: one \
                 from another process",
            )),
            // See `Scenario::replaces_window`.
            Request::ReplaceWindow => Err(unknown_request("replace-window")),
            // A subscription takes a connection of its own, which a call does not have.
            Request::Watch => Err(refusal(
                ErrorCode::Failed,
                "(watch): expected it on a connection of its own | received: it as a call",
            )),
            Request::SshSetPolicy { .. } if self.scenario.without_events => {
                Err(unknown_request("ssh-set-policy"))
            }
            Request::SshSetPolicy { key, policy } => self.set_policy(key, policy),
            // The window does not add, make or delete keys; the command line does. The
            // browser requests are the extension's.
            Request::SshAdd { .. }
            | Request::BrowserChallenge
            | Request::BrowserPair { .. }
            | Request::BrowserLogins { .. }
            | Request::BrowserFill { .. }
            | Request::BrowserProfiles
            | Request::BrowserRevoke { .. }
            | Request::SshTpmCreate { .. }
            | Request::SshTpmDelete { .. }
            | Request::SshEnclaveCreate { .. } => Err(refusal(
                ErrorCode::UnknownRequest,
                format!(
                    "(request): expected a request the window sends | received: {:?}",
                    request.name()
                ),
            )),
            // A daemon older than events is older than writes too.
            Request::VaultCreateLogin { .. }
            | Request::VaultEditLogin { .. }
            | Request::VaultTrash { .. }
            | Request::VaultGeneratePassword { .. }
            | Request::VaultCreateSshKey { .. }
                if self.scenario.without_events =>
            {
                Err(unknown_request(request.name()))
            }
            Request::VaultGeneratePassword { rules } => Self::generate(rules),
            Request::VaultCreateLogin { login } => {
                self.write(&FixtureWrite::Create(login), withdrawal)
            }
            Request::VaultEditLogin { item, changes } => {
                self.write(&FixtureWrite::Edit { item, changes }, withdrawal)
            }
            Request::VaultTrash { item } => self.write(&FixtureWrite::Trash { item }, withdrawal),
            Request::VaultCreateSshKey { key } => {
                self.write(&FixtureWrite::NewKey(key), withdrawal)
            }
            // An agent older than them does not know the writes of the other kinds.
            Request::VaultCreateNote { .. }
            | Request::VaultEditNote { .. }
            | Request::VaultCreateCard { .. }
            | Request::VaultEditCard { .. }
            | Request::VaultCreateIdentity { .. }
            | Request::VaultEditIdentity { .. }
            | Request::VaultEditSshKey { .. }
            | Request::VaultRestore { .. }
            | Request::VaultTrashed { .. }
            | Request::VaultCollections { .. }
            | Request::VaultCreateInCollections { .. }
                if self.scenario.without_events || self.scenario.without_item_types =>
            {
                Err(unknown_request(request.name()))
            }
            Request::VaultTrashed { search, .. } => self.items(search.as_deref(), true),
            Request::VaultCollections { .. } => {
                Ok(Response::VaultCollections { collections: self.scenario.collections.clone() })
            }
            // Saved as the user's own: the list does not tell the two apart.
            Request::VaultCreateInCollections { item, .. } => {
                let write = match item {
                    VaultNewItem::Login(login) => FixtureWrite::Create(login),
                    VaultNewItem::Note(note) => {
                        FixtureWrite::CreateTyped(TypedWrite::of_note(note))
                    }
                    VaultNewItem::Card(card) => {
                        FixtureWrite::CreateTyped(TypedWrite::of_card(card))
                    }
                    VaultNewItem::Identity(identity) => {
                        FixtureWrite::CreateTyped(TypedWrite::of_identity(identity))
                    }
                };
                self.write(&write, withdrawal)
            }
            Request::VaultRestore { item } => {
                self.write(&FixtureWrite::Restore { item }, withdrawal)
            }
            Request::VaultCreateNote { note } => {
                self.write(&FixtureWrite::CreateTyped(TypedWrite::of_note(note)), withdrawal)
            }
            Request::VaultEditNote { item, changes } => self.write(
                &FixtureWrite::EditTyped { item, write: TypedWrite::of_note_changes(changes) },
                withdrawal,
            ),
            Request::VaultCreateCard { card } => {
                self.write(&FixtureWrite::CreateTyped(TypedWrite::of_card(card)), withdrawal)
            }
            Request::VaultEditCard { item, changes } => self.write(
                &FixtureWrite::EditTyped { item, write: TypedWrite::of_card_changes(changes) },
                withdrawal,
            ),
            Request::VaultCreateIdentity { identity } => self
                .write(&FixtureWrite::CreateTyped(TypedWrite::of_identity(identity)), withdrawal),
            Request::VaultEditIdentity { item, changes } => self.write(
                &FixtureWrite::EditTyped { item, write: TypedWrite::of_identity_changes(changes) },
                withdrawal,
            ),
            Request::VaultEditSshKey { item, changes } => self.write(
                &FixtureWrite::EditTyped { item, write: TypedWrite::of_ssh_key_changes(changes) },
                withdrawal,
            ),
            // An agent older than events or item types is older than the folders too.
            Request::VaultFolders { .. }
            | Request::VaultFolderCreate { .. }
            | Request::VaultFolderRename { .. }
            | Request::VaultFolderMove { .. }
            | Request::VaultFolderRemove { .. }
            | Request::VaultFolderRestore { .. }
            | Request::VaultHistory { .. }
            | Request::VaultHistoryPassword { .. }
            | Request::VaultHistoryRestore { .. }
            | Request::VaultTrashEmpty
            | Request::VaultDelete { .. }
                if self.scenario.without_events || self.scenario.without_item_types =>
            {
                Err(unknown_request(request.name()))
            }
            Request::VaultFolders { .. } => self.list_folders(),
            Request::VaultFolderCreate { name, .. } => {
                self.write_folder(&folders::FolderChange::Create { name }, withdrawal)
            }
            Request::VaultFolderRename { folder, name } => {
                self.write_folder(&folders::FolderChange::Rename { folder, name }, withdrawal)
            }
            Request::VaultFolderMove { folder, parent } => self.write_folder(
                &folders::FolderChange::Move { folder, parent: parent.as_deref() },
                withdrawal,
            ),
            Request::VaultFolderRemove { folder } => {
                self.write_folder(&folders::FolderChange::Remove { folder }, withdrawal)
            }
            Request::VaultFolderRestore { folder } => {
                self.write_folder(&folders::FolderChange::Restore { folder }, withdrawal)
            }
            Request::VaultHistory { item, .. } => self.list_history(item),
            Request::VaultHistoryPassword { item, number, .. } => {
                self.history_password(item, *number)
            }
            Request::VaultHistoryRestore { item, number } => {
                self.restore_history(item, *number, withdrawal)
            }
            Request::VaultTrashEmpty => self.empty_trash(withdrawal),
            Request::VaultDelete { item } => self.delete_trashed(item, withdrawal),
            Request::VaultKeepassCreate { path, key_file } => {
                Ok(Response::KeepassCreated(chaveiro_proto::KeepassCreated {
                    path: path.clone(),
                    key_file: key_file.clone(),
                    key_file_created: key_file.is_some(),
                    key_derivation: "Argon2id".to_owned(),
                }))
            }
            Request::VaultSetup { source } => self.set_up_vault(source),
            // The window sends none of these: they are commands of the CLI.
            Request::VaultKeepassChangeKey { .. }
            | Request::VaultApproveSource
            | Request::VaultRun { .. }
            | Request::VaultCredential { .. }
            | Request::VaultImport { .. }
            | Request::VaultExport { .. }
            | Request::VaultAttachmentGet { .. }
            | Request::VaultHistoryRemove { .. }
            | Request::VaultKeepassSettings { .. }
            | Request::VaultKeepassSettingsSet { .. } => Err(refusal(
                ErrorCode::UnknownRequest,
                format!(
                    "(request): expected a request the window sends | received: {:?}",
                    request.name()
                ),
            )),
            // The window sends these, but between two vaults: `SeveralVaultsDaemon` answers
            // them from both fixtures, and one vault alone has no other to move to.
            Request::VaultMove { .. } | Request::VaultMergePreview { .. } => Err(refusal(
                ErrorCode::UnknownRequest,
                format!(
                    "(request): expected a request of an agent that serves several vaults | \
                     received: {:?}",
                    request.name()
                ),
            )),
        }
    }
}

/// Sets `edit` in `settings`, giving the value before and after as the file writes them;
/// `None` for a setting the page does not change.
fn apply_setting(settings: &mut ConfigSettings, edit: &SettingEdit) -> Option<(String, String)> {
    let (table, key) = edit.setting.rsplit_once('.')?;
    let text = |default: &str| match &edit.value {
        Some(SettingValue::Text(text)) => Some(text.clone()),
        None => Some(default.to_owned()),
        _ => None,
    };
    let flag = |default: bool| match &edit.value {
        Some(SettingValue::Flag(on)) => Some(*on),
        None => Some(default),
        _ => None,
    };
    let swap_text = |slot: &mut String, default: &str| {
        let new = text(default)?;
        Some((std::mem::replace(slot, new.clone()), new))
    };
    let swap_flag = |slot: &mut bool, default: bool| {
        let new = flag(default)?;
        Some((std::mem::replace(slot, new).to_string(), new.to_string()))
    };
    let agent = &mut settings.agent;
    match (table, key) {
        ("agent", "prompt_timeout") => swap_text(&mut agent.prompt_timeout, "1m"),
        ("agent", "burst") => swap_text(&mut agent.burst, "10s"),
        ("agent", "allow_screen_capture") => swap_flag(&mut agent.allow_screen_capture, false),
        ("agent", "language") => {
            let new = match &edit.value {
                Some(SettingValue::Text(text)) => Some(text.clone()),
                None => None,
                _ => return None,
            };
            let words =
                |language: &Option<String>| language.clone().unwrap_or_else(|| "system".to_owned());
            let was = std::mem::replace(&mut agent.language, new);
            Some((words(&was), words(&agent.language)))
        }
        ("window", "tray") => swap_flag(&mut settings.window.tray, true),
        ("window", "start_in_tray") => swap_flag(&mut settings.window.start_in_tray, false),
        ("window", "auto_type") => swap_flag(settings.window.auto_type.as_mut()?, false),
        ("window", "shortcut") => {
            let new = match &edit.value {
                Some(SettingValue::Text(text)) => Some(text.clone()),
                None => None,
                _ => return None,
            };
            let words =
                |shortcut: &Option<String>| shortcut.clone().unwrap_or_else(|| "off".into());
            let was = std::mem::replace(&mut settings.window.shortcut, new);
            Some((words(&was), words(&settings.window.shortcut)))
        }
        ("update", key) => {
            let update = settings.update.as_mut()?;
            match key {
                "check" => swap_flag(&mut update.check, true),
                "install" => swap_text(&mut update.install, "ask"),
                "channel" => {
                    let new = match &edit.value {
                        Some(SettingValue::Text(text)) => Some(text.clone()),
                        None => None,
                        _ => return None,
                    };
                    let was = std::mem::replace(&mut update.channel, new);
                    let words = |channel: Option<String>| {
                        channel.unwrap_or_else(|| update.default_channel.clone())
                    };
                    Some((words(was), words(update.channel.clone())))
                }
                _ => None,
            }
        }
        _ => {
            let vault = settings.vaults.iter_mut().find(|vault| vault.table == table)?;
            match key {
                "lock_after" => swap_text(&mut vault.lock_after, "15m"),
                "cli_gate" => swap_text(&mut vault.cli_gate, "confirm"),
                "clipboard_clear" => swap_text(&mut vault.clipboard_clear, "30s"),
                "sync_interval" => swap_text(&mut vault.sync_interval, "5m"),
                "quick_unlock_max_age" => swap_text(&mut vault.quick_unlock_max_age, "7d"),
                "quick_unlock_after_restart" => {
                    swap_flag(&mut vault.quick_unlock_after_restart, false)
                }
                "quick_unlock_login_password" => {
                    swap_flag(&mut vault.quick_unlock_login_password, false)
                }
                "relock_on" => {
                    let new = match &edit.value {
                        Some(SettingValue::List(events)) => events.clone(),
                        None => vec!["screen-lock".to_owned(), "suspend".to_owned()],
                        _ => return None,
                    };
                    let was = std::mem::replace(&mut vault.relock_on, new);
                    Some((
                        format!("[{}]", was.join(", ")),
                        format!("[{}]", vault.relock_on.join(", ")),
                    ))
                }
                _ => None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The scenarios committed with the crate.
    fn scenario_directory(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join(name)
    }

    fn open(name: &str) -> FixtureDaemon {
        match FixtureDaemon::open(&scenario_directory(name)) {
            Ok(daemon) => daemon,
            Err(message) => panic!("(fixture {name}): expected it to open | received: {message}"),
        }
    }

    /// A daemon over the standard vault whose dialogs answer at once.
    fn quick(scenario: Scenario) -> FixtureDaemon {
        let daemon = open("vault");
        FixtureDaemon { scenario: Scenario { dialog_ms: 0, sync_ms: 0, ..scenario }, ..daemon }
    }

    fn vault_state(daemon: &FixtureDaemon) -> VaultState {
        match daemon.call(&Request::VaultStatus) {
            Ok(Response::Vault(vault)) => vault.state,
            other => panic!("expected a vault | received: {other:?}"),
        }
    }

    #[test]
    fn every_committed_scenario_opens() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures");
        let mut count = 0;
        for entry in fs::read_dir(&root).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                FixtureDaemon::open(&path).unwrap_or_else(|message| panic!("{message}"));
                count += 1;
            }
        }
        assert!(count >= 6, "(fixtures): expected at least six scenarios | received: {count}");
    }

    #[test]
    fn the_standard_vault_is_realistic() {
        let daemon = open("vault");
        let Ok(Response::VaultItems { items }) =
            daemon.call(&Request::VaultItems { search: None, prompt: true })
        else {
            panic!("expected items");
        };
        assert!((35..=50).contains(&items.len()), "received: {} items", items.len());
        for item_type in [
            VaultItemType::Login,
            VaultItemType::SecureNote,
            VaultItemType::Card,
            VaultItemType::Identity,
            VaultItemType::SshKey,
            VaultItemType::BankAccount,
            VaultItemType::DriversLicense,
            VaultItemType::Passport,
        ] {
            assert!(
                items.iter().any(|item| item.item_type == item_type),
                "(items.json): expected an item of type {item_type:?} | received: none"
            );
        }
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else {
            panic!("expected keys");
        };
        assert!(keys.iter().any(|key| key.state == SshKeyState::Locked));
        assert!(keys.iter().any(|key| matches!(key.state, SshKeyState::Unlocked { .. })));
    }

    fn tail(daemon: &FixtureDaemon, limit: u32) -> Vec<AuditRecord> {
        match daemon.call(&Request::AuditTail { limit }) {
            Ok(Response::AuditTail { records }) => records,
            other => panic!("(audit-tail {limit}): expected records | received: {other:?}"),
        }
    }

    fn unix_of(record: &AuditRecord) -> u64 {
        parse_rfc3339_utc(&record.time)
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map_or_else(
                || panic!("(record time): expected an RFC 3339 time | received: {:?}", record.time),
                |elapsed| elapsed.as_secs(),
            )
    }

    #[test]
    fn the_standard_log_is_varied_recent_and_holds_no_secret() {
        let records = tail(&open("vault"), 500);
        assert!((35..=50).contains(&records.len()), "received: {} records", records.len());
        let times: Vec<u64> = records.iter().map(unix_of).collect();
        assert!(times.is_sorted(), "(audit.json): expected records oldest first");
        let age = unix_seconds().saturating_sub(times.last().copied().unwrap_or_default());
        assert!(
            (NEWEST_RECORD_AGE_SECONDS..NEWEST_RECORD_AGE_SECONDS + 30).contains(&age),
            "(newest record): expected it about {NEWEST_RECORD_AGE_SECONDS} s old | received: {age} s"
        );
        for action in [
            AuditAction::Sign,
            AuditAction::Reveal,
            AuditAction::Unlock,
            AuditAction::Lock,
            AuditAction::Login,
            AuditAction::Mutate,
        ] {
            assert!(
                records.iter().any(|record| record.event.action == action),
                "(audit.json): expected a {action:?} record | received: none"
            );
        }
        for outcome in [
            AuditOutcome::Allowed,
            AuditOutcome::Refused,
            AuditOutcome::Denied,
            AuditOutcome::Failed,
        ] {
            assert!(
                records.iter().any(|record| record.event.outcome == outcome),
                "(audit.json): expected a {outcome:?} record | received: none"
            );
        }
        // The log names fields and items, never what is in them: no reveal of a secret
        // field carries a value, and the made-up secrets appear nowhere.
        let text = serde_json::to_string(&records).unwrap();
        let secrets = fs::read_to_string(scenario_directory("vault").join("secrets.json")).unwrap();
        let values: HashMap<String, HashMap<String, String>> =
            serde_json::from_str(&secrets).unwrap();
        for (item, fields) in values {
            // Seeds of one word could appear in a name by chance; the longer values are
            // what could leak.
            for (field, value) in fields.into_iter().filter(|(_, value)| value.len() >= 8) {
                assert!(
                    !text.contains(&value),
                    "(audit.json): expected no secret value | received: the {field} of {item}"
                );
            }
        }
    }

    #[test]
    fn rebasing_keeps_the_gaps_and_leaves_unreadable_times_alone() {
        let record = |time: &str| AuditRecord {
            time: time.to_owned(),
            event: AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed),
        };
        let now = 1_800_000_000;
        let moved = rebased(
            vec![
                record("2026-01-01T00:00:00.000Z"),
                record("not a time"),
                record("2026-01-01T00:10:00.000Z"),
            ],
            now,
        );
        let unix: Vec<Option<u64>> = moved
            .iter()
            .map(|record| {
                parse_rfc3339_utc(&record.time)
                    .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                    .map(|elapsed| elapsed.as_secs())
            })
            .collect();
        assert_eq!(
            unix,
            [
                Some(now - NEWEST_RECORD_AGE_SECONDS - 600),
                None,
                Some(now - NEWEST_RECORD_AGE_SECONDS)
            ],
            "(rebased): expected the gap of ten minutes kept and the odd time untouched"
        );
        assert_eq!(moved[1].time, "not a time");
        assert_eq!(rebased(Vec::new(), now), Vec::new());
    }

    #[test]
    fn made_up_records_are_a_minute_apart_and_one_in_eight_is_refused() {
        let records = generated_audit(80, 1_800_000_000);
        assert_eq!(records.len(), 80);
        let times: Vec<u64> = records.iter().map(unix_of).collect();
        assert!(times.windows(2).all(|pair| pair[1] - pair[0] == 60), "(spacing): {times:?}");
        assert_eq!(times.last(), Some(&(1_800_000_000 - 60)));
        let refused = records.iter().filter(|record| record.event.outcome != AuditOutcome::Allowed);
        assert_eq!(refused.count(), 10, "(refused of 80): expected one in eight");
        assert!(
            records
                .iter()
                .filter(|record| record.event.outcome == AuditOutcome::Refused)
                .all(|record| record.event.reason.is_some() && record.event.approval.is_none()),
            "(refused records): expected a reason and no approval"
        );
    }

    #[test]
    fn audit_tail_answers_the_newest_records_oldest_first_up_to_the_agents_ceiling() {
        let daemon = open("vault");
        let all = tail(&daemon, 500);
        let last_three = tail(&daemon, 3);
        assert_eq!(last_three, all[all.len() - 3..], "(limit 3): expected the newest three");
        assert!(tail(&daemon, 0).is_empty(), "(limit 0): expected none");
        assert_eq!(tail(&daemon, u32::MAX), all, "(limit past the log): expected all of it");

        let large = open("large");
        assert_eq!(tail(&large, 501).len(), 501, "(large, limit 501)");
        assert_eq!(tail(&large, 50_000).len(), 5000, "(large, limit past the ceiling)");
    }

    #[test]
    fn a_scenario_without_an_audit_file_has_an_empty_log() {
        assert!(tail(&open("no-vault"), 500).is_empty());
        let none = Scenario::default();
        assert!(tail(&quick(none), 500).len() > 30, "(vault scenario): expected its log");
    }

    #[test]
    fn what_the_session_does_is_logged_announced_and_never_holds_a_value() {
        let daemon = quick(Scenario { as_window: false, ..Scenario::default() });
        let Ok(mut feed) = daemon.watch() else { panic!("(watch): expected a subscription") };
        let before = tail(&daemon, 10_000).len();
        daemon.call(&Request::SshUnlock { key: "backup".into(), keep_for: None }).unwrap();
        let Ok(Response::VaultField(field)) = daemon.call(&Request::VaultGet {
            item: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            field: "password".into(),
            prompt: true,
        }) else {
            panic!("(vault get): expected the field");
        };
        let after = tail(&daemon, 10_000);
        assert_eq!(after.len(), before + 2, "(records added): expected an unlock and a reveal");
        let (unlock, reveal) = (&after[before].event, &after[before + 1].event);
        assert_eq!(
            (unlock.action, unlock.outcome, unlock.subject.as_deref(), unlock.approval.as_deref()),
            (AuditAction::Unlock, AuditOutcome::Allowed, Some("backup"), Some("passphrase"))
        );
        assert_eq!(
            (reveal.action, reveal.subject.as_deref(), reveal.purpose.as_deref()),
            (AuditAction::Reveal, Some("GitHub"), Some("password"))
        );
        assert_eq!(reveal.approval.as_deref(), Some("confirm"));
        let written = serde_json::to_string(&after[before..]).unwrap();
        assert!(
            !written.contains(field.value.expose()),
            "(reveal record): expected no value | received: {written}"
        );
        let heard: Vec<Option<Event>> = (0..3).map(|_| next_of(feed.as_mut())).collect();
        assert_eq!(
            heard,
            [Some(Event::SshKeys), Some(Event::Audit), Some(Event::Audit)],
            "(events): expected the key change and one `audit` per record"
        );
    }

    #[test]
    fn a_denied_field_is_logged_as_denied_with_its_reason() {
        let daemon = quick(Scenario { deny_fields: vec!["ssn".into()], ..Scenario::default() });
        let before = tail(&daemon, 10_000).len();
        // The identity item of the standard vault, which holds a social security number.
        let result = daemon.call(&Request::VaultGet {
            item: "4c9e5d01-6f70-4182-ac93-bd04e5f60701".into(),
            field: "ssn".into(),
            prompt: true,
        });
        let after = tail(&daemon, 10_000);
        let last = &after.last().unwrap().event;
        assert!(
            matches!(result, Err(DaemonError::Refused(_))) && after.len() == before + 1,
            "(denied field): expected a refusal and one record | received: {result:?}, {} records",
            after.len() - before
        );
        assert_eq!(
            (last.action, last.outcome, last.reason.as_deref(), last.approval.as_deref()),
            (AuditAction::Reveal, AuditOutcome::Denied, Some("user-denied"), None)
        );
    }

    #[test]
    fn a_daemon_older_than_events_logs_without_announcing() {
        let daemon = quick(Scenario { without_events: true, ..Scenario::default() });
        assert!(daemon.watch().is_err(), "(watch): expected it refused");
        let before = tail(&daemon, 10_000).len();
        daemon.call(&Request::VaultLock).unwrap();
        assert_eq!(tail(&daemon, 10_000).len(), before + 1, "(lock): expected a record");
    }

    #[test]
    fn a_missing_scenario_file_is_named() {
        let error = FixtureDaemon::open(&scenario_directory("no-such-scenario")).unwrap_err();
        assert!(error.contains("fixture.json): expected a readable fixture file"), "{error}");
    }

    #[test]
    fn variants_change_the_vault_state() {
        assert_eq!(vault_state(&open("locked")), VaultState::Locked);
        assert_eq!(vault_state(&open("logged-out")), VaultState::LoggedOut);
        let Ok(Response::Vault(vault)) = open("sync-problem").call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert!(vault.sync_problem.is_some(), "received: {vault:?}");
        assert!(matches!(
            open("absent").call(&Request::Status),
            Err(DaemonError::NotRunning { .. })
        ));
    }

    #[test]
    fn the_large_scenario_makes_up_five_thousand_items() {
        let Ok(Response::VaultItems { items }) =
            open("large").call(&Request::VaultItems { search: None, prompt: true })
        else {
            panic!("expected items");
        };
        assert_eq!(items.len(), 5000);
        let ids: std::collections::HashSet<&str> =
            items.iter().map(|item| item.id.as_str()).collect();
        assert_eq!(ids.len(), 5000, "(generated items): expected unique ids");
    }

    #[test]
    fn lock_unlock_and_sync_change_the_session_state() {
        let daemon = quick(Scenario::default());
        assert_eq!(vault_state(&daemon), VaultState::Unlocked);
        daemon.call(&Request::VaultLock).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::Locked);
        assert!(matches!(
            daemon.call(&Request::VaultSync),
            Err(DaemonError::Refused(ControlError { code: ErrorCode::VaultLocked, .. }))
        ));
        daemon.call(&Request::VaultUnlock).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::Unlocked);
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultSync) else {
            panic!("expected a vault");
        };
        assert_eq!(vault.synced_seconds_ago, Some(0));
        daemon.call(&Request::VaultLogout).unwrap();
        assert_eq!(vault_state(&daemon), VaultState::LoggedOut);
    }

    #[test]
    fn a_login_without_an_email_is_refused_as_the_daemon_refuses_it() {
        let daemon = open("logged-out");
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 0, ..daemon.scenario.clone() },
            ..daemon
        };
        let refused = daemon.call(&Request::VaultLogin { email: None, accept_kdf_change: false });
        assert!(
            matches!(
                &refused,
                Err(DaemonError::Refused(ControlError { code: ErrorCode::Malformed, .. }))
            ),
            "received: {refused:?}"
        );
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultLogin {
            email: Some("ana@example.com".into()),
            accept_kdf_change: false,
        }) else {
            panic!("expected a vault");
        };
        assert_eq!(
            (vault.state, vault.account.as_deref()),
            (VaultState::Unlocked, Some("ana@example.com"))
        );
    }

    #[test]
    fn fields_follow_the_gate_and_the_stored_values() {
        let daemon = quick(Scenario { deny_fields: vec!["notes".into()], ..Scenario::default() });
        let get = |field: &str| {
            daemon.call(&Request::VaultGet {
                item: "GitHub".into(),
                field: field.into(),
                prompt: true,
            })
        };
        let Ok(Response::VaultField(password)) = get("password") else {
            panic!("expected a password");
        };
        assert!(!password.value.expose().is_empty());
        let Ok(Response::VaultField(code)) = get("totp") else {
            panic!("expected a code");
        };
        assert_eq!(code.value.expose().len(), 6);
        assert!(code.seconds_remaining.is_some_and(|seconds| (1..=30).contains(&seconds)));
        assert!(matches!(
            get("notes"),
            Err(DaemonError::Refused(ControlError { code: ErrorCode::NotApproved, .. }))
        ));
        let Err(DaemonError::Refused(unknown)) = get("card-code") else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.contains("expected one of its fields"), "{unknown}");
    }

    #[test]
    fn a_scenario_time_for_codes_gives_the_same_code_with_the_seconds_of_that_time() {
        let code_at = |unix: u64| {
            let daemon = quick(Scenario {
                gate: Some("none".into()),
                totp_unix_seconds: Some(unix),
                ..Scenario::default()
            });
            let request =
                Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt: false };
            match daemon.call(&request) {
                Ok(Response::VaultField(code)) => {
                    (code.value.expose().to_owned(), code.seconds_remaining)
                }
                other => panic!("(totp at {unix}): expected a code | received: {other:?}"),
            }
        };
        let (first, seconds) = code_at(1_800_000_000);
        assert_eq!(seconds, Some(30), "(code at a multiple of 30): expected 30 s left");
        let (again, _) = code_at(1_800_000_000);
        assert_eq!(again, first, "(same scenario time): expected the same code");
        let (later, seconds) = code_at(1_800_000_029);
        assert_eq!(
            (later.as_str(), seconds),
            (first.as_str(), Some(1)),
            "(29 s into the period): expected the same code with 1 s left"
        );
    }

    #[test]
    fn an_absent_value_is_refused_as_none_stored_before_the_dialog() {
        // A dialog of an hour: reaching it would hang the test.
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 3_600_000, ..Scenario::default() },
            ..open("vault")
        };
        let Err(DaemonError::Refused(absent)) = daemon.call(&Request::VaultGet {
            item: "Home router".into(),
            field: "totp".into(),
            prompt: true,
        }) else {
            panic!("expected a refusal");
        };
        assert!(absent.message.ends_with("received: none stored"), "{absent}");
        assert_eq!(absent.reason.as_deref(), Some("field-absent"));
    }

    #[test]
    fn a_field_that_needs_the_dialog_is_refused_without_a_prompt_except_to_the_window() {
        let get_code = |daemon: &FixtureDaemon| {
            daemon.call(&Request::VaultGet {
                item: "GitHub".into(),
                field: "totp".into(),
                prompt: false,
            })
        };
        // A dialog of an hour: reaching it would hang the test.
        let slow = |as_window| Scenario { dialog_ms: 3_600_000, as_window, ..Scenario::default() };
        let ordinary = FixtureDaemon { scenario: slow(false), ..open("vault") };
        let Err(DaemonError::Refused(refused)) = get_code(&ordinary) else {
            panic!("(no prompt, confirm gate): expected a refusal");
        };
        assert_eq!(
            (refused.code, refused.reason.as_deref()),
            (ErrorCode::NotApproved, Some("not-asked"))
        );
        let window = FixtureDaemon { scenario: slow(true), ..open("vault") };
        assert!(
            matches!(get_code(&window), Ok(Response::VaultField(_))),
            "(the daemon's window, confirm gate): expected the code without a dialog"
        );
    }

    #[test]
    fn items_list_their_filled_fields_and_the_status_its_settings() {
        let daemon = quick(Scenario {
            configured_email: Some("ana@example.com".into()),
            clipboard_clear_seconds: Some(45),
            ..Scenario::default()
        });
        let Ok(Response::VaultItems { items }) =
            daemon.call(&Request::VaultItems { search: Some("Home router".into()), prompt: true })
        else {
            panic!("expected items");
        };
        let router = items.first().and_then(|item| item.filled_fields.clone());
        assert_eq!(
            router.as_deref(),
            Some(["username", "password", "uri", "notes"].map(str::to_owned).as_slice()),
            "(Home router): expected every field but the one-time code"
        );
        let Ok(Response::Vault(vault)) = daemon.call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!(
            (
                vault.configured_email.as_deref(),
                vault.cli_gate.as_deref(),
                vault.clipboard_clear_seconds
            ),
            (Some("ana@example.com"), Some("confirm"), Some(45))
        );
        let Ok(Response::Vault(old)) = open("old-agent").call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!((old.cli_gate, old.clipboard_clear_seconds), (None, None));

        let adjusted = FixtureDaemon::with_scenario(&scenario_directory("vault"), |scenario| {
            scenario.gate = Some("none".into());
        })
        .unwrap_or_else(|message| panic!("{message}"));
        let Ok(Response::Vault(vault)) = adjusted.call(&Request::VaultStatus) else {
            panic!("expected a vault");
        };
        assert_eq!(
            vault.cli_gate.as_deref(),
            Some("none"),
            "(adjusted scenario): expected its gate"
        );
    }

    #[test]
    fn ssh_lock_locks_one_key_or_all_and_names_an_unknown_one() {
        let daemon = quick(Scenario::default());
        let Ok(Response::SshLocked { locked }) = daemon.call(&Request::SshLock { key: None })
        else {
            panic!("expected a count");
        };
        assert!(locked >= 1);
        assert_eq!(
            daemon.call(&Request::SshLock { key: None }),
            Ok(Response::SshLocked { locked: 0 })
        );
        let Err(DaemonError::Refused(unknown)) =
            daemon.call(&Request::SshLock { key: Some("nope".into()) })
        else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.ends_with("received: \"nope\""), "{unknown}");
    }

    #[test]
    fn ssh_unlock_unlocks_a_locked_key_once_and_names_an_unknown_one() {
        let daemon = quick(Scenario::default());
        daemon.call(&Request::SshLock { key: None }).unwrap();
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else {
            panic!("expected the keys");
        };
        let name = keys[0].name.clone();
        let unlock = Request::SshUnlock { key: name.clone(), keep_for: None };

        assert_eq!(
            daemon.call(&unlock),
            Ok(Response::SshUnlocked {
                key: name.clone(),
                already: false,
                remaining_seconds: Some(28_800)
            })
        );
        assert_eq!(
            daemon.call(&unlock),
            Ok(Response::SshUnlocked { key: name, already: true, remaining_seconds: Some(28_800) })
        );
        let Err(DaemonError::Refused(unknown)) =
            daemon.call(&Request::SshUnlock { key: "nope".into(), keep_for: None })
        else {
            panic!("expected a refusal");
        };
        assert!(unknown.message.ends_with("received: \"nope\""), "{unknown}");
    }

    #[test]
    fn ssh_unlock_refuses_a_key_file_without_a_passphrase() {
        let daemon = quick(Scenario::default());
        let refused = daemon.call(&Request::SshUnlock { key: "ci-bot".into(), keep_for: None });
        let Err(DaemonError::Refused(refusal)) = refused else {
            panic!("(ci-bot, no passphrase): expected a refusal | received: {refused:?}");
        };
        assert_eq!(refusal.code, ErrorCode::NotAllowed, "{refusal}");
        assert!(refusal.message.contains("expected a key file with a passphrase"), "{refusal}");
    }

    #[test]
    fn a_watch_sent_as_a_call_is_refused() {
        let Err(DaemonError::Refused(refused)) = open("vault").call(&Request::Watch) else {
            panic!("(watch as a call): expected a refusal");
        };
        assert!(refused.message.contains("on a connection of its own"), "{refused}");
        assert_eq!(
            open("vault").call(&Request::OpenWindow),
            Ok(Response::WindowOpened { already: true })
        );
    }

    #[test]
    fn a_window_is_replaced_only_where_the_scenario_says_so() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures/vault");
        let with = |replaces_window: bool, as_window: bool| {
            FixtureDaemon::with_scenario(&directory, |scenario| {
                scenario.replaces_window = replaces_window;
                scenario.as_window = as_window;
            })
            .unwrap()
        };
        let listed = |daemon: &FixtureDaemon| {
            let Response::Status(status) = daemon.status() else { panic!("expected a status") };
            status.capabilities.unwrap_or_default().iter().any(|name| name == "replace-window")
        };
        let code = |answer: Result<Response, DaemonError>| match answer {
            Err(DaemonError::Refused(refusal)) => Some(refusal.code),
            Ok(_) | Err(_) => None,
        };

        let older = with(false, true);
        assert!(!listed(&older), "(default scenario): expected replace-window unlisted");
        assert_eq!(code(older.call(&Request::ReplaceWindow)), Some(ErrorCode::UnknownRequest));
        let replacing = with(true, true);
        assert!(listed(&replacing), "(replaces_window): expected replace-window listed");
        assert_eq!(replacing.call(&Request::ReplaceWindow), Ok(Response::WindowReplaced));
        let not_its_window = with(true, false);
        assert_eq!(code(not_its_window.call(&Request::ReplaceWindow)), Some(ErrorCode::NotAllowed));
    }

    fn settings_edit(setting: &str, value: SettingValue) -> SettingEdit {
        SettingEdit { setting: setting.to_owned(), value: Some(value) }
    }

    #[test]
    fn a_settings_save_that_tightens_asks_nothing_and_a_denied_loosening_changes_nothing() {
        let daemon = quick(Scenario { policy_answers: vec!["deny".into()], ..Scenario::default() });
        let Ok(Response::Settings(before)) = daemon.call(&Request::Settings) else {
            panic!("(settings): expected the settings")
        };
        assert_eq!(before.vaults[0].table, "vault", "(single vault): expected its [vault] table");

        let tighter = Request::SettingsSet {
            settings: vec![settings_edit("vault.lock_after", SettingValue::Text("5m".into()))],
        };
        let Ok(Response::SettingsSet { settings, changes }) = daemon.call(&tighter) else {
            panic!("(tightening save): expected it written")
        };
        assert_eq!(changes, ["vault.lock_after 15m → 5m"]);
        assert_eq!(settings.vaults[0].lock_after, "5m");
        assert_eq!(daemon.state().policy_dialogs, 0, "(tightening save): expected no dialog");

        let looser = Request::SettingsSet {
            settings: vec![settings_edit("vault.cli_gate", SettingValue::Text("none".into()))],
        };
        match daemon.call(&looser) {
            Err(DaemonError::Refused(refusal)) => assert_eq!(refusal.code, ErrorCode::NotApproved),
            other => panic!("(denied loosening): expected not-approved | received: {other:?}"),
        }
        assert_eq!(daemon.state().policy_dialogs, 1, "(loosening save): expected one dialog");
        let Ok(Response::Settings(after)) = daemon.call(&Request::Settings) else {
            panic!("(settings): expected the settings")
        };
        assert_eq!(after.vaults[0].cli_gate, before.vaults[0].cli_gate);
    }

    /// Zero is the shortest time, not "never": cutting to it keeps nothing longer.
    #[test]
    fn a_settings_save_that_cuts_times_to_zero_asks_nothing() {
        let daemon = quick(Scenario::default());
        let zero = |setting: &str| settings_edit(setting, SettingValue::Text("0s".into()));
        let cut = Request::SettingsSet {
            settings: vec![zero("vault.lock_after"), zero("vault.clipboard_clear")],
        };
        let Ok(Response::SettingsSet { changes, .. }) = daemon.call(&cut) else {
            panic!("(cut to 0s): expected it written")
        };
        assert_eq!(changes, ["vault.lock_after 15m → 0s", "vault.clipboard_clear 30s → 0s"]);
        assert_eq!(daemon.state().policy_dialogs, 0, "(cut to 0s): expected no dialog");
    }

    #[test]
    fn an_agent_older_than_events_does_not_know_the_settings() {
        let daemon = quick(Scenario { without_events: true, ..Scenario::default() });
        match daemon.call(&Request::Settings) {
            Err(DaemonError::Refused(refusal)) => {
                assert_eq!(refusal.code, ErrorCode::UnknownRequest);
            }
            other => panic!("(old agent settings): expected unknown-request | received: {other:?}"),
        }
    }

    fn next_of(feed: &mut dyn EventFeed) -> Option<Event> {
        match feed.next_event() {
            Ok(event) => event,
            Err(error) => {
                panic!("(fixture events): expected an event or the end | received: {error}")
            }
        }
    }

    #[test]
    fn a_subscription_hears_each_change_and_ends_when_the_daemon_stops() {
        let daemon = quick(Scenario::default());
        let Ok(mut feed) = daemon.watch() else { panic!("(watch): expected a subscription") };
        assert!(!feed.is_window(), "(watch): expected an ordinary client by default");
        daemon.call(&Request::VaultLock).unwrap();
        daemon.call(&Request::VaultUnlock).unwrap();
        daemon.call(&Request::VaultSync).unwrap();
        daemon.call(&Request::SshLock { key: None }).unwrap();
        daemon.call(&Request::Reload).unwrap();
        // A raise is for the daemon's window only.
        daemon.call(&Request::OpenWindow).unwrap();
        daemon.call(&Request::Stop).unwrap();
        let heard: Vec<Option<Event>> = (0..10).map(|_| next_of(feed.as_mut())).collect();
        assert_eq!(
            heard,
            [
                Some(Event::Vault { change: VaultChange::Locked, vault: Some("default".into()) }),
                // The lock and the unlock are in the audit log.
                Some(Event::Audit),
                Some(Event::Vault { change: VaultChange::Unlocked, vault: Some("default".into()) }),
                Some(Event::Audit),
                Some(Event::Vault { change: VaultChange::Replaced, vault: Some("default".into()) }),
                Some(Event::SshKeys),
                // So is the keys' lock.
                Some(Event::Audit),
                Some(Event::Reloaded),
                Some(Event::Stopping),
                None,
            ]
        );
    }

    #[test]
    fn the_window_scenario_is_raised_and_a_failing_sync_says_so() {
        let daemon = quick(Scenario {
            as_window: true,
            sync_problem: Some("server down".into()),
            ..Scenario::default()
        });
        let Ok(mut feed) = daemon.watch() else { panic!("(watch): expected a subscription") };
        assert!(feed.is_window());
        daemon.call(&Request::OpenWindow).unwrap();
        assert!(daemon.call(&Request::VaultSync).is_err());
        assert_eq!(next_of(feed.as_mut()), Some(Event::Raise));
        assert_eq!(
            next_of(feed.as_mut()),
            Some(Event::Vault { change: VaultChange::SyncFailed, vault: Some("default".into()) })
        );
    }

    #[test]
    fn a_daemon_older_than_events_does_not_know_watch_and_an_absent_one_is_not_running() {
        let old = quick(Scenario { without_events: true, ..Scenario::default() });
        match old.watch() {
            Err(DaemonError::Refused(refusal)) => {
                assert_eq!(refusal.code, ErrorCode::UnknownRequest);
            }
            Err(other) => panic!("(watch): expected UnknownRequest | received: {other:?}"),
            Ok(_) => panic!("(watch): expected UnknownRequest | received: a subscription"),
        }
        assert!(matches!(open("absent").watch(), Err(DaemonError::NotRunning { .. })));
        let Ok(Response::SshKeys { keys }) = old.call(&Request::SshKeys) else {
            panic!("(old daemon): expected the keys");
        };
        let said: Vec<Option<bool>> = keys.iter().map(|key| key.passphrase).collect();
        assert!(
            said.iter().all(Option::is_none),
            "(old daemon passphrase): expected none | received: {said:?}"
        );
    }

    #[test]
    fn a_retention_reads_as_seconds_or_none() {
        assert_eq!(retained_seconds("8h"), Some(28_800));
        assert_eq!(retained_seconds("15m"), Some(900));
        assert_eq!(retained_seconds("30s"), Some(30));
        assert_eq!(retained_seconds("session"), None);
        assert_eq!(retained_seconds("h"), None);
        assert_eq!(retained_seconds(""), None);
    }

    #[test]
    fn made_up_codes_last_thirty_seconds() {
        let (first, remaining) = made_up_totp("seed", 60);
        assert_eq!(remaining, 30);
        assert_eq!(made_up_totp("seed", 89).0, first);
        assert_eq!(made_up_totp("seed", 89).1, 1);
        assert_ne!(made_up_totp("seed", 90).0, first);
    }

    fn policy_of(daemon: &FixtureDaemon, name: &str) -> SshKeyPolicy {
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else {
            panic!("(ssh-keys): expected the key list");
        };
        keys.into_iter().find(|key| key.name == name).expect("(key): expected it listed").policy
    }

    fn set_policy(
        daemon: &FixtureDaemon,
        name: &str,
        policy: SshKeyPolicy,
    ) -> Result<Response, DaemonError> {
        daemon.call(&Request::SshSetPolicy { key: name.into(), policy })
    }

    fn refused_reason(outcome: Result<Response, DaemonError>) -> Option<String> {
        match outcome {
            Err(DaemonError::Refused(refusal)) => refusal.reason,
            other => panic!("(set policy): expected a refusal | received: {other:?}"),
        }
    }

    #[test]
    fn an_approved_policy_edit_changes_the_key_and_is_logged() {
        let daemon = quick(Scenario::default());
        let wanted = SshKeyPolicy { retain: "1h".into(), ..policy_of(&daemon, "infra") };

        let Ok(Response::SshPolicySet { key, changes }) =
            set_policy(&daemon, "infra", wanted.clone())
        else {
            panic!("(set policy): expected it saved");
        };
        assert_eq!(key.policy, wanted);
        assert_eq!(changes, ["retain 8h → 1h"]);
        assert_eq!(policy_of(&daemon, "infra"), wanted);
        let Response::AuditTail { records } = daemon.audit_tail(1) else { unreachable!() };
        let event = &records[0].event;
        assert_eq!((event.action, event.outcome), (AuditAction::Policy, AuditOutcome::Allowed));
        assert_eq!(event.approval.as_deref(), Some("confirm"));
        assert_eq!(event.purpose.as_deref(), Some("retain 8h → 1h"));
    }

    #[test]
    fn a_denied_policy_edit_changes_nothing() {
        let daemon = quick(Scenario { policy_answers: vec!["deny".into()], ..Scenario::default() });
        let before = policy_of(&daemon, "infra");
        let looser = SshKeyPolicy { gate: "none".into(), ..before.clone() };

        assert_eq!(
            refused_reason(set_policy(&daemon, "infra", looser)).as_deref(),
            Some("user-denied")
        );
        assert_eq!(policy_of(&daemon, "infra"), before);
    }

    #[test]
    fn an_invalid_policy_is_refused_with_the_value_named() {
        let daemon = quick(Scenario::default());
        let wrong = SshKeyPolicy { retain: "8 hours".into(), ..policy_of(&daemon, "infra") };
        let outcome = set_policy(&daemon, "infra", wrong);
        let Err(DaemonError::Refused(refusal)) = &outcome else {
            panic!("(set policy): expected a refusal | received: {outcome:?}");
        };
        assert!(refusal.message.contains("\"8 hours\""), "received: {}", refusal.message);
    }

    #[test]
    fn a_vault_key_is_edited_only_within_its_item_and_only_while_unlocked() {
        let daemon = quick(Scenario::default());
        let carried = policy_of(&daemon, "deploy");
        let looser = SshKeyPolicy { gate: "confirm".into(), ..carried.clone() };
        assert_eq!(
            refused_reason(set_policy(&daemon, "deploy", looser)).as_deref(),
            Some("beyond-item")
        );
        let tighter = SshKeyPolicy { gui_only: true, ..carried };
        assert!(matches!(
            set_policy(&daemon, "deploy", tighter),
            Ok(Response::SshPolicySet { .. })
        ));

        let locked = open("locked");
        let Ok(Response::SshKeys { keys }) = locked.call(&Request::SshKeys) else { unreachable!() };
        let deploy = keys.iter().find(|key| key.name == "deploy").unwrap();
        assert!(
            deploy.policy_edit.as_ref().is_some_and(|edit| edit.blocked.is_some()),
            "(locked vault): expected editing blocked | received: {:?}",
            deploy.policy_edit
        );
        let tighter = SshKeyPolicy { gui_only: true, ..deploy.policy.clone() };
        assert_eq!(
            refused_reason(set_policy(&locked, "deploy", tighter)).as_deref(),
            Some("vault-locked")
        );
    }

    #[test]
    fn an_older_agent_offers_no_policy_editing() {
        let daemon = quick(Scenario { without_events: true, ..Scenario::default() });
        let Ok(Response::SshKeys { keys }) = daemon.call(&Request::SshKeys) else { unreachable!() };
        assert!(keys.iter().all(|key| key.policy_edit.is_none()));
        let policy = keys[0].policy.clone();
        let outcome = set_policy(&daemon, &keys[0].name, policy);
        let Err(DaemonError::Refused(refusal)) = outcome else {
            panic!("(older agent): expected a refusal | received: {outcome:?}");
        };
        assert_eq!(refusal.code, ErrorCode::UnknownRequest);
    }

    const GITHUB: &str = "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10";
    const ACME: &str = "1f0c2a19-7b3e-4c51-9a2d-0e6f5b8c4d19";
    const HETZNER: &str = "1f0c2a14-7b3e-4c51-9a2d-0e6f5b8c4d14";

    /// The standard vault with its refused and conflicting items, dialogs answered at once.
    fn writable(write_answers: &[&str]) -> FixtureDaemon {
        let daemon = open("vault");
        let scenario = Scenario {
            dialog_ms: 0,
            sync_ms: 0,
            write_answers: write_answers.iter().map(|answer| (*answer).to_owned()).collect(),
            ..daemon.scenario.clone()
        };
        FixtureDaemon { scenario, ..daemon }
    }

    fn listed(daemon: &FixtureDaemon) -> Vec<VaultItem> {
        match daemon.call(&Request::VaultItems { search: None, prompt: false }) {
            Ok(Response::VaultItems { items }) => items,
            other => panic!("(vault-items): expected items | received: {other:?}"),
        }
    }

    fn written(outcome: Result<Response, DaemonError>) -> VaultWritten {
        match outcome {
            Ok(Response::VaultWritten(written)) => written,
            other => panic!("(write): expected it written | received: {other:?}"),
        }
    }

    fn refusal_of(outcome: Result<Response, DaemonError>) -> ControlError {
        match outcome {
            Err(DaemonError::Refused(refusal)) => refusal,
            other => panic!("(write): expected a refusal | received: {other:?}"),
        }
    }

    #[test]
    fn a_database_the_agent_writes_takes_a_trash_and_still_refuses_a_login() {
        let database = open("keepass");
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 0, sync_ms: 0, ..database.scenario.clone() },
            ..database
        };
        let done = written(daemon.call(&Request::VaultTrash { item: "Intranet".into() }));
        assert_eq!(done.item, "Intranet");
        assert!(
            listed(&daemon).iter().all(|item| item.name != "Intranet"),
            "(items after a trash): expected Intranet gone from the list"
        );
        let refusal =
            refusal_of(daemon.call(&Request::VaultLogin { email: None, accept_kdf_change: false }));
        assert_eq!(refusal.reason.as_deref(), Some("unsupported-by-vault"));
    }

    #[test]
    fn a_database_an_older_agent_reads_refuses_what_its_source_cannot_do_in_the_agents_words() {
        let daemon = open("keepass-read-only");
        let expect = |request: Request, reason: &str, message: &str| {
            let refusal = refusal_of(daemon.call(&request));
            assert_eq!(
                (refusal.code, refusal.reason.as_deref(), refusal.message.as_str()),
                (ErrorCode::NotAllowed, Some(reason), message),
                "({})",
                request.name()
            );
        };
        let kind = "received: a KeePass database file";
        let login = "a vault with an account on a server";
        expect(
            Request::VaultLogin { email: None, accept_kdf_change: false },
            "unsupported-by-vault",
            &format!("(vault ~/work.kdbx): expected {login} to log in | {kind}"),
        );
        expect(
            Request::VaultLogout,
            "unsupported-by-vault",
            &format!("(vault ~/work.kdbx): expected {login} to log out | {kind}"),
        );
        expect(
            Request::VaultSync,
            "unsupported-by-vault",
            &format!(
                "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync | {kind}"
            ),
        );
        expect(
            Request::VaultTrash { item: "Intranet".into() },
            "read-only-vault",
            &format!(
                "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | {kind}"
            ),
        );
        // What a read-only source does take: a listing, and quick unlock.
        assert!(
            daemon.call(&Request::VaultItems { search: None, prompt: false }).is_ok(),
            "(vault-items): expected the listing of a database"
        );
        assert!(
            daemon.call(&Request::VaultQuickUnlockEnable).is_ok(),
            "(vault-quick-unlock-enable): expected a database to seal its key"
        );
        // An account has no such refusal.
        assert!(
            !matches!(
                quick(Scenario::default()).call(&Request::VaultSync),
                Err(DaemonError::Refused(ref refusal)) if refusal.code == ErrorCode::NotAllowed
            ),
            "(sync of an account): expected no refusal for the source"
        );
    }

    #[test]
    fn a_request_older_daemons_lack_is_refused_by_its_name() {
        let DaemonError::Refused(refused) = unknown_request("vault-trash") else {
            panic!("(unknown request): expected a refusal");
        };
        assert_eq!(refused.code, ErrorCode::UnknownRequest);
        assert_eq!(
            refused.message,
            "(request): expected a request this daemon knows | received: \"vault-trash\""
        );
    }

    #[test]
    fn a_created_login_is_listed_with_its_filled_fields_and_its_secrets_readable() {
        let daemon = writable(&[]);
        let login = VaultLogin {
            name: "Forgejo".into(),
            username: Some("ana".into()),
            password: Some(SecretText::new("s3cret-Value".into())),
            uris: vec!["https://code.example".into(), String::new()],
            fields: vec![VaultCustomField {
                name: "PIN".into(),
                value: SecretText::new("4321".into()),
                hidden: Some(true),
                kind: None,
            }],
            favorite: true,
            ..VaultLogin::default()
        };
        let done = written(daemon.call(&Request::VaultCreateLogin { login }));
        assert_eq!(done.item, "Forgejo");
        let items = listed(&daemon);
        let Some(item) = items.iter().find(|item| item.id == done.item_id) else {
            panic!("(vault-items): expected {} listed | received: none", done.item_id);
        };
        assert_eq!(item.subtitle.as_deref(), Some("ana"));
        assert_eq!(item.uris, ["https://code.example"], "(uris): expected the empty one dropped");
        assert!(item.favorite);
        assert_eq!(
            item.filled_fields.as_deref(),
            Some(["username", "password", "uri", "PIN"].map(str::to_owned).as_slice())
        );
        let Ok(Response::VaultField(field)) = daemon.call(&Request::VaultGet {
            item: done.item_id,
            field: "password".into(),
            prompt: true,
        }) else {
            panic!("(vault get): expected the new password");
        };
        assert_eq!(field.value.expose(), "s3cret-Value");
    }

    #[test]
    fn an_edit_changes_what_it_sets_and_keeps_the_rest() {
        let daemon = writable(&[]);
        let changes = VaultLoginChanges {
            name: Some("GitHub personal".into()),
            totp: Some(SecretText::new(String::new())),
            favorite: Some(false),
            ..VaultLoginChanges::default()
        };
        let done = written(daemon.call(&Request::VaultEditLogin { item: GITHUB.into(), changes }));
        assert_eq!((done.item.as_str(), done.item_id.as_str()), ("GitHub personal", GITHUB));
        let items = listed(&daemon);
        let item = items.iter().find(|item| item.id == GITHUB).unwrap();
        assert_eq!(item.subtitle.as_deref(), Some("ana"), "(user name): expected it kept");
        assert!(!item.favorite);
        let filled = item.filled_fields.clone().unwrap_or_default();
        assert!(
            !filled.contains(&"totp".to_owned()) && filled.contains(&"password".to_owned()),
            "(filled fields): expected the code cleared and the password kept | received: {filled:?}"
        );
    }

    #[test]
    fn a_trashed_login_leaves_the_list() {
        let daemon = writable(&[]);
        let before = listed(&daemon).len();
        written(daemon.call(&Request::VaultTrash { item: GITHUB.into() }));
        let after = listed(&daemon);
        assert_eq!(after.len(), before - 1);
        assert!(after.iter().all(|item| item.id != GITHUB), "(trash): expected GitHub gone");
    }

    #[test]
    fn refusals_denials_and_conflicts_answer_as_the_agent_does_and_write_nothing() {
        let daemon = writable(&["deny"]);
        let before = listed(&daemon);
        let rename = |name: &str| VaultLoginChanges {
            name: Some(name.into()),
            ..VaultLoginChanges::default()
        };
        let cases = [
            (
                Request::VaultEditLogin { item: GITHUB.into(), changes: rename("x") },
                ErrorCode::NotApproved,
                "user-denied",
            ),
            (
                Request::VaultEditLogin { item: ACME.into(), changes: rename("x") },
                ErrorCode::Failed,
                "refused",
            ),
            (Request::VaultTrash { item: ACME.into() }, ErrorCode::Failed, "refused"),
            (
                Request::VaultEditLogin { item: HETZNER.into(), changes: rename("x") },
                ErrorCode::Failed,
                "conflict",
            ),
            (
                Request::VaultEditLogin {
                    item: GITHUB.into(),
                    changes: VaultLoginChanges::default(),
                },
                ErrorCode::Failed,
                "nothing-to-change",
            ),
            (Request::VaultTrash { item: "nowhere".into() }, ErrorCode::Failed, "unknown-item"),
            // A bank account is of no kind the agent writes.
            (
                Request::VaultTrash { item: "6eb07f01-8192-43a4-ce15-df2607180901".into() },
                ErrorCode::Failed,
                "wrong-type",
            ),
            // A note is edited by its own request.
            (
                Request::VaultEditLogin {
                    item: "2a7c3b01-4d5e-4f60-8a71-9b82c3d4e501".into(),
                    changes: rename("x"),
                },
                ErrorCode::Failed,
                "not-a-login",
            ),
            (
                Request::VaultCreateLogin { login: VaultLogin::default() },
                ErrorCode::Failed,
                "invalid-item",
            ),
        ];
        for (request, code, reason) in cases {
            let refusal = refusal_of(daemon.call(&request));
            assert_eq!(
                (refusal.code, refusal.reason.as_deref()),
                (code, Some(reason)),
                "({}): expected {code:?} for {reason} | received: {refusal:?}",
                request.name()
            );
        }
        assert_eq!(listed(&daemon), before, "(refused writes): expected nothing changed");
    }

    #[test]
    fn a_locked_vault_refuses_writes_and_an_older_agent_knows_none() {
        let locked = open("locked");
        let refusal = refusal_of(locked.call(&Request::VaultTrash { item: GITHUB.into() }));
        assert_eq!(refusal.code, ErrorCode::VaultLocked);

        let old = open("old-agent");
        for request in [
            Request::VaultTrash { item: GITHUB.into() },
            Request::VaultGeneratePassword { rules: PasswordRules::default() },
        ] {
            assert_eq!(refusal_of(old.call(&request)).code, ErrorCode::UnknownRequest);
        }
    }

    #[test]
    fn generated_passwords_follow_the_rules_and_bad_rules_are_named() {
        let rules = PasswordRules { length: 32, symbols: false, ..PasswordRules::default() };
        let Ok(Response::GeneratedPassword { password }) = FixtureDaemon::generate(&rules) else {
            panic!("(generate): expected a password");
        };
        assert_eq!(password.expose().len(), 32);
        assert!(password.expose().chars().all(char::is_alphanumeric), "(no symbols)");

        let none = PasswordRules {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..PasswordRules::default()
        };
        let refusal = refusal_of(FixtureDaemon::generate(&none));
        assert!(refusal.message.contains("expected at least one of"), "{}", refusal.message);
    }

    fn trashed(daemon: &FixtureDaemon) -> Vec<VaultItem> {
        match daemon.call(&Request::VaultTrashed { search: None, prompt: false }) {
            Ok(Response::VaultItems { items }) => items,
            other => panic!("(vault-trashed): expected items | received: {other:?}"),
        }
    }

    fn secret(text: &str) -> Option<SecretText> {
        Some(SecretText::new(text.to_owned()))
    }

    #[test]
    fn a_created_card_lists_its_brand_last_digits_and_secrets_and_an_edit_changes_them() {
        let daemon = writable(&[]);
        let card = VaultCard {
            name: "Inter Visa".into(),
            brand: Some("Visa".into()),
            number: secret("4111 1111 1111 1234"),
            code: secret("321"),
            ..VaultCard::default()
        };
        let made = written(daemon.call(&Request::VaultCreateCard { card }));
        let item = listed(&daemon).into_iter().find(|item| item.id == made.item_id);
        let item = item.unwrap_or_else(|| panic!("(created card): expected it listed"));
        assert_eq!(item.item_type, VaultItemType::Card);
        assert_eq!(item.subtitle.as_deref(), Some("Visa, *1234"));
        assert_eq!(
            item.filled_fields.as_deref(),
            Some(&["card-number".to_owned(), "card-code".to_owned()][..])
        );

        let changes = VaultCardChanges {
            brand: Some("Mastercard".into()),
            code: secret(""),
            ..VaultCardChanges::default()
        };
        written(daemon.call(&Request::VaultEditCard { item: made.item_id.clone(), changes }));
        let item = listed(&daemon).into_iter().find(|item| item.id == made.item_id);
        let item = item.unwrap_or_else(|| panic!("(edited card): expected it listed"));
        assert_eq!(item.subtitle.as_deref(), Some("Mastercard, *1234"));
        assert_eq!(item.filled_fields.as_deref(), Some(&["card-number".to_owned()][..]));
        // The plain fields are listed, as the agent lists them; the number never is.
        assert_eq!(
            item.card,
            Some(VaultListedCard {
                brand: Some("Mastercard".into()),
                ..VaultListedCard::default()
            })
        );

        // A card of `items.json` lists its plain fields, and an edit changes them.
        let itau = "3b8d4c02-5e6f-4071-9b82-ac93d4e5f602";
        let changes =
            VaultCardChanges { exp_year: Some("2033".into()), ..VaultCardChanges::default() };
        written(daemon.call(&Request::VaultEditCard { item: itau.into(), changes }));
        let item = listed(&daemon).into_iter().find(|item| item.id == itau);
        let card = item.and_then(|item| item.card);
        assert_eq!(
            card.map(|card| (card.cardholder_name, card.exp_month, card.exp_year)),
            Some((Some("ANA P SOUZA".into()), Some("3".into()), Some("2033".into())))
        );
    }

    #[test]
    fn notes_and_identities_are_created_and_edited_by_their_own_requests() {
        let daemon = writable(&[]);
        let note =
            VaultNote { name: "Alarm".into(), notes: secret("1234"), ..VaultNote::default() };
        let made = written(daemon.call(&Request::VaultCreateNote { note }));
        let changes = VaultNoteChanges { favorite: Some(true), ..VaultNoteChanges::default() };
        written(daemon.call(&Request::VaultEditNote { item: made.item_id.clone(), changes }));
        let listed_note = listed(&daemon).into_iter().find(|item| item.id == made.item_id);
        assert!(
            listed_note.is_some_and(|item| item.favorite
                && item.item_type == VaultItemType::SecureNote
                && item.filled_fields.as_deref() == Some(&["notes".to_owned()][..])),
            "(edited note): expected a favorite note with its notes filled"
        );

        let identity = VaultIdentity {
            name: "Carla".into(),
            identity: VaultIdentityFields {
                first_name: Some("Carla".into()),
                last_name: Some("Lima".into()),
                ssn: secret("123-45-6789"),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentity::default()
        };
        let made = written(daemon.call(&Request::VaultCreateIdentity { identity }));
        let item = listed(&daemon).into_iter().find(|item| item.id == made.item_id);
        let item = item.unwrap_or_else(|| panic!("(created identity): expected it listed"));
        assert_eq!(item.subtitle.as_deref(), Some("Carla Lima"));
        assert_eq!(item.filled_fields.as_deref(), Some(&["ssn".to_owned()][..]));

        // A note's request on an identity is refused, naming the kind it expected.
        let changes = VaultNoteChanges { name: Some("x".into()), ..VaultNoteChanges::default() };
        let refusal =
            refusal_of(daemon.call(&Request::VaultEditNote { item: made.item_id, changes }));
        assert_eq!(refusal.reason.as_deref(), Some("wrong-type"), "{}", refusal.message);
        assert!(refusal.message.contains("expected a secure note item"), "{}", refusal.message);
    }

    #[test]
    fn a_notes_custom_fields_are_kept_reordered_and_a_misfit_order_refused() {
        let daemon = writable(&[]);
        let note = VaultNote {
            name: "Alarm".into(),
            fields: vec![
                VaultCustomField::of_kind(
                    "zone".into(),
                    SecretText::new("3".into()),
                    VaultFieldKind::Text,
                ),
                VaultCustomField::of_kind(
                    "code".into(),
                    SecretText::new("1234".into()),
                    VaultFieldKind::Hidden,
                ),
            ],
            ..VaultNote::default()
        };
        let made = written(daemon.call(&Request::VaultCreateNote { note }));
        let names_of = |daemon: &FixtureDaemon| -> Vec<(String, VaultFieldKind)> {
            let item = listed(daemon).into_iter().find(|item| item.id == made.item_id);
            item.and_then(|item| item.custom_fields)
                .unwrap_or_default()
                .into_iter()
                .map(|field| (field.name, field.kind))
                .collect()
        };
        assert_eq!(
            names_of(&daemon),
            [
                ("zone".to_owned(), VaultFieldKind::Text),
                ("code".to_owned(), VaultFieldKind::Hidden)
            ]
        );

        let changes = VaultNoteChanges {
            remove_fields: vec!["zone".into()],
            fields: vec![VaultCustomField::of_kind(
                "panel".into(),
                SecretText::new("hall".into()),
                VaultFieldKind::Text,
            )],
            field_order: Some(vec!["panel".into(), "code".into()]),
            ..VaultNoteChanges::default()
        };
        written(daemon.call(&Request::VaultEditNote { item: made.item_id.clone(), changes }));
        let names: Vec<String> = names_of(&daemon).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["panel", "code"], "(edited note): expected the asked order");

        let misfit = VaultNoteChanges {
            field_order: Some(vec!["code".into()]),
            ..VaultNoteChanges::default()
        };
        let refusal = refusal_of(
            daemon.call(&Request::VaultEditNote { item: made.item_id.clone(), changes: misfit }),
        );
        assert_eq!(refusal.reason.as_deref(), Some("invalid-item"), "{}", refusal.message);
        assert!(
            refusal.message.contains("expected the names of the custom fields"),
            "{}",
            refusal.message
        );
        let names: Vec<String> = names_of(&daemon).into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, ["panel", "code"], "(refused order): expected nothing changed");
    }

    #[test]
    fn a_trashed_item_moves_to_the_trash_with_its_secrets_and_a_restore_brings_it_back() {
        let daemon = writable(&[]);
        assert_eq!(trashed(&daemon).len(), 4, "(standard trash): expected four items");
        written(daemon.call(&Request::VaultTrash { item: GITHUB.into() }));
        assert!(listed(&daemon).iter().all(|item| item.id != GITHUB));
        assert!(trashed(&daemon).iter().any(|item| item.id == GITHUB));

        // Only the trash is searched for a restore.
        let refusal = refusal_of(daemon.call(&Request::VaultRestore { item: ACME.into() }));
        assert_eq!(refusal.reason.as_deref(), Some("unknown-item"), "{}", refusal.message);

        let back = written(daemon.call(&Request::VaultRestore { item: GITHUB.into() }));
        assert_eq!(back.item_id, GITHUB);
        assert!(trashed(&daemon).iter().all(|item| item.id != GITHUB));
        let Ok(Response::VaultField(field)) = daemon.call(&Request::VaultGet {
            item: GITHUB.into(),
            field: "password".into(),
            prompt: true,
        }) else {
            panic!("(restored GitHub): expected its password readable");
        };
        assert!(
            !field.value.expose().is_empty(),
            "(restored GitHub): expected its password kept | received: an empty one"
        );
    }

    #[test]
    fn an_agent_older_than_item_types_lists_none_of_their_requests_and_knows_none() {
        let old = open("old-item-types");
        let Response::Status(status) = old.status() else { panic!("expected a status") };
        let listed_requests = status.capabilities.unwrap_or_default();
        for name in ITEM_TYPE_REQUESTS {
            assert!(
                !listed_requests.iter().any(|listed| listed == name),
                "(old-item-types): expected {name} unlisted | received: {listed_requests:?}"
            );
        }
        assert!(listed_requests.iter().any(|listed| listed == "vault-create-login"));
        let refusal = refusal_of(old.call(&Request::VaultTrashed { search: None, prompt: false }));
        assert_eq!(refusal.code, ErrorCode::UnknownRequest);
        let card = listed(&old).into_iter().find(|item| item.item_type == VaultItemType::Card);
        assert!(
            card.is_some_and(|card| card.edit_refusal.is_some()
                && card.trash_refusal.is_some()
                && card.card.is_none()),
            "(old-item-types): expected a card listed as neither edited nor trashed, \
             and without its plain fields"
        );
    }

    #[test]
    fn typed_values_keep_the_get_names_of_their_secrets_and_make_the_subtitle() {
        assert_eq!(kept_name("number"), "card-number");
        assert_eq!(kept_name("passport_number"), "passport-number");
        assert_eq!(kept_name("city"), "city");
        let values: HashMap<String, String> =
            [("brand", "Amex"), ("card-number", "37")].map(|(k, v)| (k.into(), v.into())).into();
        assert_eq!(typed_subtitle(VaultItemType::Card, &values).as_deref(), Some("Amex"));
        assert_eq!(typed_subtitle(VaultItemType::SecureNote, &values), None);
        assert_eq!(kind_words(VaultItemType::Identity), "an identity");
        assert!(edited(VaultItemType::Card, true) && !edited(VaultItemType::Card, false));
    }

    fn quick_unlock_of(outcome: Result<Response, DaemonError>) -> VaultQuickUnlock {
        match outcome {
            Ok(Response::VaultQuickUnlock(held)) => held,
            other => panic!("(quick unlock): expected its state | received: {other:?}"),
        }
    }

    /// The purpose, approval and outcome of the newest record.
    fn newest_record(daemon: &FixtureDaemon) -> (Option<String>, Option<String>, AuditOutcome) {
        let record = tail(daemon, 1).pop().unwrap_or_else(|| panic!("(audit): expected a record"));
        (record.event.purpose, record.event.approval, record.event.outcome)
    }

    #[test]
    fn quick_unlock_turns_on_through_the_dialog_and_off_without_one_and_is_logged() {
        let daemon = quick(Scenario::default());
        let off = quick_unlock_of(daemon.call(&Request::VaultQuickUnlockStatus));
        assert_eq!(
            (off.enabled, off.unavailable.clone(), off.expires_in_seconds),
            (false, None, None),
            "(fresh vault fixture): expected quick unlock off and available"
        );
        assert_eq!(off.warning.len(), 3, "(status): expected the agent's warning lines");

        let on = quick_unlock_of(daemon.call(&Request::VaultQuickUnlockEnable));
        assert!(
            on.enabled && on.expires_in_seconds.is_some_and(|left| left > 13 * 86_400),
            "(enabled): expected it on for about 14 days | received: {on:?}"
        );
        assert_eq!(
            newest_record(&daemon),
            (Some("quick-unlock on".into()), Some("master-password".into()), AuditOutcome::Allowed)
        );
        let off = quick_unlock_of(daemon.call(&Request::VaultQuickUnlockDisable));
        assert!(!off.enabled, "(disabled): expected it off");
        assert_eq!(
            newest_record(&daemon),
            (Some("quick-unlock off".into()), None, AuditOutcome::Allowed)
        );
        // Off again is no change, and no record.
        let records = tail(&daemon, 10_000).len();
        daemon.call(&Request::VaultQuickUnlockDisable).unwrap();
        assert_eq!(tail(&daemon, 10_000).len(), records, "(disabled twice): expected one record");

        // Locked, it cannot be turned on, and it can be turned off.
        daemon.call(&Request::VaultQuickUnlockEnable).unwrap();
        daemon.call(&Request::VaultLock).unwrap();
        let refusal = refusal_of(daemon.call(&Request::VaultQuickUnlockEnable));
        assert_eq!(refusal.code, ErrorCode::VaultLocked, "(enable while locked)");
        assert!(!quick_unlock_of(daemon.call(&Request::VaultQuickUnlockDisable)).enabled);
    }

    #[test]
    fn quick_unlock_is_refused_where_it_cannot_run_or_the_dialog_is_denied() {
        let reason = "Windows Hello is not set up on this device";
        let unavailable = quick(Scenario {
            quick_unlock_unavailable: Some(reason.into()),
            ..Scenario::default()
        });
        let held = quick_unlock_of(unavailable.call(&Request::VaultQuickUnlockStatus));
        assert_eq!(held.unavailable.as_deref(), Some(reason));
        let refusal = refusal_of(unavailable.call(&Request::VaultQuickUnlockEnable));
        assert_eq!(
            (refusal.code, refusal.message.as_str()),
            (
                ErrorCode::Failed,
                "(quick unlock): expected Windows Hello ready to use | received: Windows Hello is \
                 not set up on this device"
            )
        );

        let denied = quick(Scenario { deny_quick_unlock: true, ..Scenario::default() });
        let refusal = refusal_of(denied.call(&Request::VaultQuickUnlockEnable));
        assert_eq!(
            (refusal.code, refusal.reason.as_deref()),
            (ErrorCode::NotApproved, Some("user-denied"))
        );
        assert_eq!(
            newest_record(&denied),
            (Some("quick-unlock on".into()), None, AuditOutcome::Denied)
        );
        assert!(!quick_unlock_of(denied.call(&Request::VaultQuickUnlockStatus)).enabled);
    }

    #[test]
    fn a_vault_with_quick_unlock_on_unlocks_with_windows_hello() {
        let daemon = open("quick-unlock");
        let daemon = FixtureDaemon {
            scenario: Scenario { dialog_ms: 0, ..daemon.scenario.clone() },
            ..daemon
        };
        assert!(quick_unlock_of(daemon.call(&Request::VaultQuickUnlockStatus)).enabled);
        daemon.call(&Request::VaultUnlock).unwrap();
        assert_eq!(newest_record(&daemon).1.as_deref(), Some("quick-unlock"), "(quick unlock on)");

        // Where Windows Hello cannot run, the master password unlocks.
        let mut scenario = daemon.scenario.clone();
        scenario.quick_unlock_unavailable = Some("a remote desktop session".into());
        let unavailable = FixtureDaemon { scenario, ..open("quick-unlock") };
        unavailable.call(&Request::VaultUnlock).unwrap();
        assert_eq!(
            newest_record(&unavailable).1.as_deref(),
            Some("master-password"),
            "(quick unlock on, Windows Hello unavailable)"
        );
    }

    #[test]
    fn an_agent_older_than_quick_unlock_does_not_know_its_requests() {
        let requests = [
            Request::VaultQuickUnlockStatus,
            Request::VaultQuickUnlockEnable,
            Request::VaultQuickUnlockDisable,
        ];
        for name in ["old-agent", "old-item-types"] {
            let old = open(name);
            for request in &requests {
                assert_eq!(
                    refusal_of(old.call(request)).code,
                    ErrorCode::UnknownRequest,
                    "(fixture {name}, {})",
                    request.name()
                );
            }
            let Response::Status(status) = old.status() else {
                panic!("(fixture {name}): expected a status");
            };
            let listed = status.capabilities.unwrap_or_default();
            assert!(
                !listed.iter().any(|listed| QUICK_UNLOCK_REQUESTS.contains(&listed.as_str())),
                "(fixture {name}): expected no quick unlock request listed | received: {listed:?}"
            );
        }
        assert_eq!(
            QUICK_UNLOCK_REQUESTS,
            requests.map(|request| request.name()),
            "(QUICK_UNLOCK_REQUESTS): expected the names of the three requests"
        );
    }
}
