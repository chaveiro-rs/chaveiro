// SPDX-License-Identifier: GPL-3.0-or-later

//! The baseline of the configuration: what the user last approved, kept where a restart
//! reads it, and authenticated so that a program of the user's cannot rewrite it.
//!
//! A reload that loosens a key or a setting asks the user first. A start has nothing to
//! compare with, so without a baseline a program that writes `gate = "none"` and ends the
//! agent gets the looser file loaded unasked. The baseline is what a start compares with.
//!
//! # What it holds
//!
//! The name, fingerprint and policy of each key file served, the settings a reload
//! compares (`agent.burst` and the settings of each vault, by its name) and
//! `agent.prompter`. A vault key is
//! not in it: its policy comes from its item, which the file can only tighten, and the
//! vault is what the user's account protects.
//!
//! # How it is authenticated
//!
//! The file carries an HMAC-SHA256 over its content and the name of the key that made it.
//! The key is derived (HKDF-SHA256, a label of its own for each use) from a secret a
//! program of the user's cannot read for itself: the user key of the vault account, or the
//! decrypted private key of a passphrase-protected key file. The derived key is kept in
//! memory while the agent runs, so a baseline can be written after the vault locked
//! again; it is never written, logged or sent, and the secret it comes from never leaves
//! its owner.
//!
//! When several keys are held, the one that signs is the vault's if the vault was unlocked
//! in this run, else the key file whose fingerprint sorts first among the ones unlocked.
//! The baseline names the key it was signed with, so a start knows which unlock verifies
//! it.
//!
//! # What it does not bind: replay
//!
//! The HMAC covers the content and the key name and no generation, so a copy of an older
//! baseline, put back with the file it approved, authenticates as well as the newest one.
//! A counter would need storage that only the owner of the key can write, and the vault
//! accounts and key files the keys come from have none that works for all of them. The
//! status therefore says "the last baseline this device kept", never that the baseline is
//! the newest; `docs/security.md` lists it among what is still open.
//!
//! # What a start does with it
//!
//! Nothing can be verified until a key is held, so at start the agent serves with the
//! stricter of the file and the baseline ([`ConfigBaseline::hold_back_config`] and
//! [`ConfigBaseline::hold_back_entries`]), and with the bundled dialog in place of a
//! `[agent].prompter` the baseline does not name. A baseline nobody has authenticated yet
//! can make the agent stricter, never looser, except for the prompter, which is why that
//! one is held back apart.
//!
//! The first unlock that yields the key the baseline names verifies it
//! ([`ConfigBaseline::offer`]). The daemon then compares the file with what is served, as
//! a reload does, and asks the user about whatever it loosens.
//!
//! Without a baseline (a first run), or when there is none and nothing could ever
//! authenticate one (no key file with a passphrase, no vault), the configuration is served
//! as the file says. The first unlock records the configuration in force. A baseline that
//! is there but could not be authenticated, because the file dropped the vault and the
//! passphrases, still holds the file to what it says, as an unverified floor, and the
//! prompter stays held back: the file decides whether a key could be found, so it cannot
//! be what makes the baseline go away. `chaveiro status` says which of these applies.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::config::{Config, VaultConfig, VaultSource, default_file_key_policy};
use chaveiro_core::config_loosening::{SecuritySettings, VaultSettings};
use chaveiro_core::duration::{format_duration, parse_duration};
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, PromptMode, RelockEvent};
use chaveiro_core::policy_change::{PolicyText, stricter_policy};
use chaveiro_core::secret::SecretBytes;
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_prompt_proto as proto;
use chaveiro_proto::ProblemKind;
use chaveiro_ssh::agent::{Approver, AskOutcome, KeyEntry};
use chaveiro_ssh::key::{KeySource, UnlockError};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::diagnostics;
use crate::keys::KeyProblem;

type HmacSha256 = Hmac<Sha256>;

/// The version of the file's layout.
const FORMAT_VERSION: u32 = 1;

/// What the HKDF of a vault user key is told it makes: one use, no other.
pub(crate) const VAULT_LABEL: &[u8] = b"chaveiro configuration baseline v1: vault user key";
/// What the HKDF of a key file's private key is told it makes.
const KEY_FILE_LABEL: &[u8] = b"chaveiro configuration baseline v1: key file";
/// Starts what the MAC covers, so the same key cannot authenticate another kind of record.
const MAC_CONTEXT: &[u8] = b"chaveiro configuration baseline v1 mac";

/// The subject of the audit records about the baseline.
const AUDIT_SUBJECT: &str = "configuration baseline";

/// A key that authenticates the baseline, with the name the baseline records it by.
pub(crate) struct MacKey {
    /// `vault:<source>` or `key-file:<fingerprint>`. Not a secret.
    id: String,
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for MacKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacKey").field("id", &self.id).field("bytes", &"<redacted>").finish()
    }
}

impl MacKey {
    /// The key of the vault named `source`, from what `VaultAccount::derived_key` gave for
    /// [`VAULT_LABEL`].
    pub(crate) fn of_vault(source: &str, derived: Zeroizing<[u8; 32]>) -> Self {
        Self { id: format!("vault:{source}"), bytes: derived }
    }

    /// Whether `current`, the key its source gives now, has taken this one's place: the
    /// same id with other bytes, as after a master key change.
    pub(crate) fn is_replaced_by(&self, current: &Self) -> bool {
        self.id == current.id && self.bytes != current.bytes
    }

    /// The key of the key file with `fingerprint`, from its decrypted private key.
    pub(crate) fn of_key_file(fingerprint: &str, private_key: &[u8]) -> Option<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        // A 32-byte output is far below the HKDF limit, so this cannot fail.
        Hkdf::<Sha256>::new(None, private_key).expand(KEY_FILE_LABEL, bytes.as_mut_slice()).ok()?;
        Some(Self { id: format!("key-file:{fingerprint}"), bytes })
    }

    fn is_vault(&self) -> bool {
        self.id.starts_with("vault:")
    }
}

/// A key file's source that hands the key it derives to the baseline each time the
/// passphrase unlocks it.
///
/// The derived key is sent to another thread: the unlock runs inside the dialog of a
/// signature, which holds the agent's prompt turn, and whatever the baseline then asks the
/// user must not wait for it.
pub(crate) struct KeyFileWatch {
    inner: Box<dyn KeySource>,
    fingerprint: String,
    derived: mpsc::Sender<MacKey>,
}

impl KeyFileWatch {
    pub(crate) fn new(
        inner: Box<dyn KeySource>,
        fingerprint: &str,
        derived: mpsc::Sender<MacKey>,
    ) -> Self {
        Self { inner, fingerprint: fingerprint.to_owned(), derived }
    }
}

impl KeySource for KeyFileWatch {
    fn protection(&self) -> Protection {
        self.inner.protection()
    }

    fn ready(&self) -> Option<SecretBytes> {
        self.inner.ready()
    }

    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        let key = self.inner.unlock(secret)?;
        if let Some(derived) = MacKey::of_key_file(&self.fingerprint, key.expose()) {
            // Nobody is listening once the daemon stops, and nothing is lost then.
            let _ = self.derived.send(derived);
        }
        Ok(key)
    }

    fn policy_now(&self) -> Option<KeyPolicy> {
        self.inner.policy_now()
    }

    fn origins_named_locally(&self) -> Vec<OriginRule> {
        self.inner.origins_named_locally()
    }
}

/// The dialog of the daemon while it is not known whether the file's `agent.prompter` is
/// the one the user approved.
///
/// A program of the user's that swaps the prompter in the file between two starts gets its
/// own program asked to approve every signature, so until the baseline says the file's
/// prompter is the approved one, the bundled dialog asks instead.
pub(crate) struct ApprovedPrompter {
    bundled: Box<dyn Approver>,
    named: Box<dyn Approver>,
    baseline: Arc<ConfigBaseline>,
}

impl ApprovedPrompter {
    pub(crate) fn new(
        bundled: Box<dyn Approver>,
        named: Box<dyn Approver>,
        baseline: Arc<ConfigBaseline>,
    ) -> Self {
        Self { bundled, named, baseline }
    }

    fn in_use(&self) -> &dyn Approver {
        if self.baseline.prompter_trusted() { &*self.named } else { &*self.bundled }
    }
}

impl Approver for ApprovedPrompter {
    fn available(&self) -> Prompter {
        self.in_use().available()
    }

    fn ask(
        &self,
        request: &proto::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        self.in_use().ask(request, cancelled, respond)
    }

    fn runs_quick_unlock(&self) -> bool {
        self.in_use().runs_quick_unlock()
    }

    fn names_vaults(&self) -> bool {
        self.in_use().names_vaults()
    }
}

/// Every dialog goes through this: it tells the baseline which warnings about a vault's
/// source the user approved a dialog past, the only way an unlock vouches for a source
/// (see [`ConfigBaseline::vouch_for`]).
pub(crate) struct WarningWitness {
    inner: Box<dyn Approver>,
    baseline: Arc<ConfigBaseline>,
}

impl WarningWitness {
    pub(crate) fn new(inner: Box<dyn Approver>, baseline: Arc<ConfigBaseline>) -> Self {
        Self { inner, baseline }
    }
}

impl Approver for WarningWitness {
    fn available(&self) -> Prompter {
        self.inner.available()
    }

    fn ask(
        &self,
        request: &proto::PromptRequest,
        cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
    ) -> AskOutcome {
        let warned = request.unapproved_source.as_ref().map(|source| source.source.as_str());
        self.inner.ask(request, cancelled, &mut |response| {
            // Noted before the answer is applied: the unlock it brings is followed on
            // another thread, which looks for the note. Noting a wrong password is
            // harmless, since only an unlock vouches.
            if let Some(source) = warned
                && response.decision == proto::Decision::Approve
            {
                self.baseline.note_accepted_warning(source);
            }
            respond(response)
        })
    }

    fn runs_quick_unlock(&self) -> bool {
        self.inner.runs_quick_unlock()
    }
}

/// One key file as the baseline records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovedKey {
    name: String,
    fingerprint: String,
    policy: ApprovedPolicy,
}

/// A key's policy, each value in the configuration's own syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedPolicy {
    gate: String,
    retain: String,
    max_retain: String,
    relock_on: Vec<String>,
    origins: Vec<String>,
    gui_only: bool,
    burst: bool,
}

impl ApprovedPolicy {
    fn of(policy: &KeyPolicy) -> Self {
        Self {
            gate: policy.gate.to_string(),
            retain: policy.retain.to_string(),
            max_retain: policy.max_retain.to_string(),
            relock_on: policy.relock_on.iter().map(ToString::to_string).collect(),
            origins: policy.origins.iter().map(ToString::to_string).collect(),
            gui_only: policy.prompt == PromptMode::GuiOnly,
            burst: policy.burst,
        }
    }

    fn to_policy(&self, key: &str) -> Result<KeyPolicy, String> {
        PolicyText {
            gate: &self.gate,
            retain: &self.retain,
            max_retain: &self.max_retain,
            relock_on: &self.relock_on,
            origins: &self.origins,
            gui_only: self.gui_only,
            burst: self.burst,
        }
        .parse(key)
        .map_err(|errors| errors.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))
    }
}

/// `[agent]`: the settings a reload compares, and the prompter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedAgent {
    burst: String,
    /// `agent.prompter` as the file wrote it; `None` is the bundled dialog.
    prompter: Option<String>,
    /// `agent.allow_screen_capture`. A record written before the setting existed has
    /// none, and approved the default: no capture. Left out while `false`, so such a
    /// record serializes as it did and its MAC, computed over the serialization, holds.
    #[serde(default, skip_serializing_if = "is_false")]
    allow_screen_capture: bool,
}

/// For `skip_serializing_if`, which passes a reference.
fn is_false(value: &bool) -> bool {
    !*value
}

/// The settings of one vault, each at its default when the file had no table for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedVault {
    cli_gate: String,
    lock_after: String,
    relock_on: Vec<String>,
    clipboard_clear: String,
    quick_unlock_max_age: String,
    quick_unlock_after_restart: bool,
    /// What the vault reads, as [`chaveiro_core::config::VaultSource::identity`] writes it,
    /// so a name the user approved pointed at another database or account is a vault the
    /// baseline does not know. Left out of a record written before it was recorded, which
    /// serializes as it did, so its MAC holds; see [`ApprovedVault::sealed_label`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    /// For a record without `source`, the label of the vault whose key sealed it, noted
    /// when it is read: all such a record vouches for. Never written, so it leaves the MAC
    /// alone. A record a key file sealed vouches for no vault without a source.
    #[serde(skip)]
    sealed_label: Option<String>,
}

impl ApprovedVault {
    fn of(settings: &VaultSettings, source: Option<String>) -> Self {
        Self {
            source,
            sealed_label: None,
            cli_gate: settings.cli_gate.to_string(),
            lock_after: settings.lock_after.map_or_else(|| "never".to_owned(), format_duration),
            relock_on: settings.relock_on.iter().map(ToString::to_string).collect(),
            clipboard_clear: format_duration(settings.clipboard_clear),
            quick_unlock_max_age: format_duration(settings.quick_unlock_max_age),
            quick_unlock_after_restart: settings.quick_unlock_after_restart,
        }
    }

    /// The settings, read back. `table` names the vault's table in an error.
    fn to_settings(&self, table: &str) -> Result<VaultSettings, String> {
        let duration = |setting: &str, text: &str| {
            parse_duration(text).map_err(|message| format!("({table}.{setting}): {message}"))
        };
        let mut relock_on = BTreeSet::new();
        for event in &self.relock_on {
            relock_on.insert(
                event
                    .parse::<RelockEvent>()
                    .map_err(|message| format!("({table}.relock_on): {message}"))?,
            );
        }
        Ok(VaultSettings {
            cli_gate: self
                .cli_gate
                .parse::<Gate>()
                .map_err(|message| format!("({table}.cli_gate): {message}"))?,
            lock_after: match self.lock_after.as_str() {
                "never" => None,
                text => Some(duration("lock_after", text)?),
            },
            relock_on,
            clipboard_clear: duration("clipboard_clear", &self.clipboard_clear)?,
            quick_unlock_max_age: duration("quick_unlock_max_age", &self.quick_unlock_max_age)?,
            quick_unlock_after_restart: self.quick_unlock_after_restart,
        })
    }
}

/// The security-relevant configuration the user approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approved {
    keys: Vec<ApprovedKey>,
    agent: ApprovedAgent,
    /// The vault called `default`: the one of a `[vault]` table, or `[vaults.default]`.
    /// Left out for a file without it, so a vault added later counts as added. A record
    /// written before a file could name several vaults always has it, at the defaults for
    /// a file without a vault, and reads as one that approved such a vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<ApprovedVault>,
    /// The other vaults, by name. Left out while there is none, so a record of one vault
    /// serializes as it did and its MAC, computed over the serialization, holds.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    vaults: BTreeMap<String, ApprovedVault>,
}

impl Approved {
    /// What `config` says, with the key files `entries` serve for it. Vault keys are left
    /// out.
    pub(crate) fn of(config: &Config, entries: &[KeyEntry]) -> Self {
        let settings = SecuritySettings::of(config);
        Self {
            keys: entries
                .iter()
                .filter(|entry| entry.kind == proto::KeySource::File)
                .map(|entry| ApprovedKey {
                    name: entry.name.clone(),
                    fingerprint: entry.public.fingerprint.clone(),
                    policy: ApprovedPolicy::of(&entry.policy),
                })
                .collect(),
            agent: ApprovedAgent {
                burst: format_duration(settings.burst),
                prompter: config.agent.prompter.clone(),
                allow_screen_capture: settings.allow_screen_capture,
            },
            vault: settings.vaults.get(VaultConfig::DEFAULT_NAME).map(|vault| {
                ApprovedVault::of(vault, settings.sources.get(VaultConfig::DEFAULT_NAME).cloned())
            }),
            vaults: settings
                .vaults
                .iter()
                .filter(|(name, _)| *name != VaultConfig::DEFAULT_NAME)
                .map(|(name, vault)| {
                    (name.clone(), ApprovedVault::of(vault, settings.sources.get(name).cloned()))
                })
                .collect(),
        }
    }

    /// This record with only the vaults called `names`; the others then read as added.
    fn only_vaults(&self, names: &BTreeSet<String>) -> Self {
        let mut approved = self.clone();
        if !names.contains(VaultConfig::DEFAULT_NAME) {
            approved.vault = None;
        }
        approved.vaults.retain(|name, _| names.contains(name));
        approved
    }

    /// The settings outside the keys.
    fn settings(&self) -> Result<SecuritySettings, String> {
        let burst = parse_duration(&self.agent.burst)
            .map_err(|message| format!("(agent.burst): {message}"))?;
        let mut vaults = BTreeMap::new();
        let mut sources = BTreeMap::new();
        let mut labels = BTreeMap::new();
        let named = self.vaults.iter().map(|(name, vault)| (name.as_str(), vault));
        let default = self.vault.iter().map(|vault| (VaultConfig::DEFAULT_NAME, vault));
        for (name, vault) in default.chain(named) {
            let table = if name == VaultConfig::DEFAULT_NAME {
                "vault".to_owned()
            } else {
                format!("vaults.{name}")
            };
            vaults.insert(name.to_owned(), vault.to_settings(&table)?);
            if let Some(source) = &vault.source {
                sources.insert(name.to_owned(), source.clone());
            }
            if let Some(label) = &vault.sealed_label {
                labels.insert(name.to_owned(), label.clone());
            }
        }
        Ok(SecuritySettings {
            burst,
            allow_screen_capture: self.agent.allow_screen_capture,
            vaults,
            sources,
            labels,
        })
    }

    /// This record as read from a file whose MAC key is `mac_key`. A default vault without
    /// a source, from a version that recorded none, is noted as the vault that sealed it
    /// when a vault's key did: the MAC vouches for that vault's label and nothing more.
    fn sealed_by(&self, mac_key: &str) -> Self {
        let mut approved = self.clone();
        if let (Some(vault), Some(label)) = (&mut approved.vault, mac_key.strip_prefix("vault:"))
            && vault.source.is_none()
        {
            vault.sealed_label = Some(label.to_owned());
        }
        approved
    }

    /// Whether it records what each of its vaults reads. A record from a version that
    /// recorded no sources is sealed again with them once verified.
    fn records_every_source(&self) -> bool {
        self.vault.iter().chain(self.vaults.values()).all(|vault| vault.source.is_some())
    }

    /// Whether every policy in it parses.
    fn is_readable(&self) -> Result<(), String> {
        self.settings()?;
        for key in &self.keys {
            key.policy.to_policy(&key.name)?;
        }
        Ok(())
    }

    /// The name of the key with `fingerprint`, as it was when approved.
    fn key_name(&self, fingerprint: &str) -> Option<&str> {
        self.keys.iter().find(|key| key.fingerprint == fingerprint).map(|key| key.name.as_str())
    }

    /// Whether `config` and the key files `entries` serve for it ask for less than this
    /// does: a setting or a policy that `stricter` would change, or a prompter this does
    /// not name. A prompter answers every question the agent asks, so one that was not
    /// approved is the loosest change a file can make; naming none, the bundled dialog,
    /// is never a loosening.
    fn is_loosened_by(&self, config: &Config, entries: &[KeyEntry]) -> bool {
        if config.agent.prompter.is_some() && config.agent.prompter != self.agent.prompter {
            return true;
        }
        let Ok(approved) = self.settings() else { return false };
        let wanted = SecuritySettings::of(config);
        // A vault the user did not approve serves its keys and takes a master password in
        // the agent's dialogs, whatever its settings.
        if SecuritySettings::stricter(&approved, &wanted) != wanted
            || SecuritySettings::adds_vaults(&approved, &wanted)
        {
            return true;
        }
        entries.iter().filter(|entry| entry.kind == proto::KeySource::File).any(|entry| {
            let held = self.policy_for(&entry.public.fingerprint, &entry.name);
            stricter_policy(&held, &entry.policy) != entry.policy
        })
    }

    /// The policy this holds the key with `fingerprint` to: what was approved for it, or
    /// what an entry that sets nothing but its path gets, for a key it does not know.
    fn policy_for(&self, fingerprint: &str, name: &str) -> KeyPolicy {
        self.keys
            .iter()
            .find(|key| key.fingerprint == fingerprint)
            .and_then(|key| key.policy.to_policy(name).ok())
            .unwrap_or_else(default_file_key_policy)
    }
}

/// What the file holds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFile {
    version: u32,
    /// The key the MAC was made with.
    mac_key: String,
    approved: Approved,
    /// Hexadecimal.
    mac: String,
}

/// A baseline as read, not yet authenticated.
struct Stored {
    mac_key: String,
    approved: Approved,
    mac: Vec<u8>,
}

/// Reads the text of a baseline file, which is not authenticated yet.
fn parse(text: &str) -> Result<Stored, String> {
    let file: StoredFile = serde_json::from_str(text)
        .map_err(|error| format!("(baseline): expected a baseline file | received: {error}"))?;
    if file.version != FORMAT_VERSION {
        return Err(format!(
            "(baseline version): expected {FORMAT_VERSION} | received: {}",
            file.version
        ));
    }
    let mac = from_hex(&file.mac).ok_or_else(|| {
        format!("(baseline mac): expected hexadecimal digits | received: {:?}", file.mac)
    })?;
    file.approved.is_readable()?;
    Ok(Stored { mac_key: file.mac_key, approved: file.approved, mac })
}

/// The MAC of `approved` under `key`, ready to be finished or checked against a stored one.
/// `mac_key_id` is the name the file gives the key, which the MAC covers.
fn mac_of(key: &MacKey, mac_key_id: &str, approved: &Approved) -> Result<HmacSha256, String> {
    let content = serde_json::to_vec(approved).map_err(|error| error.to_string())?;
    let mut mac = HmacSha256::new_from_slice(key.bytes.as_slice())
        .map_err(|error| format!("(baseline mac key): {error}"))?;
    mac.update(MAC_CONTEXT);
    // Length first, so the id and the content cannot run into each other.
    mac.update(&(mac_key_id.len() as u64).to_be_bytes());
    mac.update(mac_key_id.as_bytes());
    mac.update(&content);
    Ok(mac)
}

/// The text of the file for `approved` signed with `key`.
fn seal(key: &MacKey, approved: &Approved) -> Result<String, String> {
    let mac = mac_of(key, &key.id, approved)?.finalize().into_bytes();
    serde_json::to_string_pretty(&StoredFile {
        version: FORMAT_VERSION,
        mac_key: key.id.clone(),
        approved: approved.clone(),
        mac: to_hex(&mac),
    })
    .map_err(|error| error.to_string())
}

/// A vault source as [`VaultSource::identity`] writes it, in the words a dialog shows: the
/// server and, in brackets, the account (`https://vault.example.com (ana@example.com)`), or
/// the database path. An identity of a kind this build does not know is shown as it is.
fn source_words(identity: &str) -> String {
    if let Some(path) = identity.strip_prefix("keepass ") {
        return path.to_owned();
    }
    if let Some(rest) = identity.strip_prefix("bitwarden ") {
        // The server is a URL, which holds no space; the email follows it, empty when the
        // file names none.
        return match rest.split_once(' ') {
            Some((server, "")) => server.to_owned(),
            Some((server, email)) => format!("{server} ({email})"),
            None => rest.to_owned(),
        };
    }
    identity.to_owned()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(text.get(2 * index..2 * index + 2)?, 16).ok())
        .collect()
}

/// Where the baseline is kept.
pub(crate) trait BaselineFile: Send + Sync {
    /// The text of the file; `None` when there is none.
    fn read(&self) -> io::Result<Option<String>>;
    /// Replaces the file with `text`, all of it or none of it.
    fn replace(&self, text: &str) -> io::Result<()>;
}

/// The file on disk, replaced the way the configuration file is.
pub(crate) struct SystemBaselineFile(ConfigFile);

impl SystemBaselineFile {
    pub(crate) fn at(path: &Path) -> Self {
        Self(ConfigFile::new(path))
    }
}

impl BaselineFile for SystemBaselineFile {
    fn read(&self) -> io::Result<Option<String>> {
        self.0.read()
    }

    fn replace(&self, text: &str) -> io::Result<()> {
        self.0.replace(text)
    }
}

/// How much of the configuration the baseline vouches for right now.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Standing {
    /// No baseline: the configuration is served as the file says, and the first unlock
    /// records it.
    NoBaseline,
    /// Nothing the agent serves could authenticate a baseline: no key file with a
    /// passphrase and no vault. As `NoBaseline`, with that said.
    NothingToVerifyWith,
    /// A baseline is there and nothing the agent serves could authenticate it, so it holds
    /// the file to what it says without being believed: the stricter of the two is served
    /// until `chaveiro reload` loads what the user approves.
    NoKeyForBaseline,
    /// A file is there and is not a baseline this build reads.
    Unusable(String),
    /// A baseline waits for the first unlock of the key it was signed with.
    Waiting {
        /// The key the baseline names.
        key_id: String,
        /// That key in words: `the vault`, or the name of the key file.
        what: String,
    },
    /// The baseline does not match its MAC.
    Tampered {
        /// The key the baseline names.
        key_id: String,
    },
    /// The baseline matched its MAC at an unlock of this run.
    Verified,
    /// What this run recorded, with nothing before it to verify.
    Recorded,
    /// What the user approved is not written yet: no key is held to sign it with.
    Unrecorded,
    /// The baseline matched, the file loosens what it holds, and the user refused to load
    /// it. The configuration in force is the stricter one.
    Refused(String),
}

/// What the baseline says to `chaveiro status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// Whether the configuration in force was checked against an authenticated baseline.
    pub(crate) verified: bool,
    /// Why it was or was not, in words.
    pub(crate) detail: String,
    /// What to show among the problems, for a baseline that is wrong or a file the user
    /// has not approved.
    pub(crate) problem: Option<KeyProblem>,
}

/// What offering a key to the baseline came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offer {
    /// The key changed nothing about what is vouched for.
    Nothing,
    /// The key authenticated the baseline: the file is now to be compared with it.
    Verified,
    /// The key signed what the user approved, which was waiting for a key.
    Recorded,
    /// The key does not authenticate the baseline.
    Tampered,
}

struct Inner {
    /// What the configuration in force is held to: the baseline as read at start, then
    /// what each load the user approved set.
    floor: Option<Approved>,
    /// The baseline as read, until it is judged.
    stored: Option<Stored>,
    standing: Standing,
    /// The keys held, by id.
    keys: BTreeMap<String, MacKey>,
    /// The prompter the configuration was last approved with: `None` is the bundled one.
    approved_prompter: Option<String>,
    /// True while the file loosens what is in force and the user has not approved it.
    held_back: bool,
    /// True while what `floor` holds is not on disk, for lack of a key.
    unwritten: bool,
    /// True while `floor` vouches for no vault source: it is what the file said at a start
    /// without a baseline, which nobody approved, or a baseline whose MAC did not match.
    /// Recording it at an unlock does not change that before the next start.
    sources_unvouched: bool,
    /// True when this start found no baseline and nothing on the device shows an earlier
    /// run (see [`VaultHistory`]): no vault warns, and the first unlock records every
    /// vault. Decided once for the device, never per vault, so a vault a program adds
    /// beside one the user has is not a first run. False once anything is approved, and
    /// once a baseline fails its MAC.
    first_run: bool,
    /// While `sources_unvouched` outside a first run: the vaults the baseline this run
    /// writes records. A vault gets in when the user approved a dialog that warned about
    /// its source and that unlocked it. The others are left out, so the next start reads
    /// them as added: going past the warning on one vault approves that vault alone.
    vouched: BTreeSet<String>,
    /// The sources, in the words the dialogs show, of the warnings the user approved a
    /// dialog past in this run. An unlock with no such dialog (a background quick unlock,
    /// a database that needs no password) vouches for nothing.
    accepted_warnings: BTreeSet<String>,
}

/// Whether a vault left a trace of an earlier run on this device, as it was before this
/// start opened the vault: for a Bitwarden account, the index a login writes in its
/// cache; for a KeePass database, its cache directory.
///
/// With no baseline, a device with no trace of any vault (and no vault in its audit log)
/// is taken as a first run and its dialogs do not warn: every new user would otherwise
/// see the warning on their first login, and learn to click through it. A trace means a
/// baseline would have been written at the first unlock, so a missing one is suspicious.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum VaultHistory {
    /// Nothing of the vault was on disk at start.
    Unused,
    /// What its use leaves was there at start.
    Used,
}

/// The baseline of the configuration and what a restart does with it. See the module docs.
pub(crate) struct ConfigBaseline {
    file: Box<dyn BaselineFile>,
    audit: Arc<dyn AuditSink>,
    /// `agent.prompter` as the file wrote it at start: the one that is used once approved.
    started_prompter: Option<String>,
    inner: Mutex<Inner>,
}

impl fmt::Debug for ConfigBaseline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfigBaseline").finish_non_exhaustive()
    }
}

impl ConfigBaseline {
    /// Reads the baseline for an agent that starts with `config`. `can_authenticate` is
    /// false when nothing the agent serves could ever authenticate one.
    pub(crate) fn start(
        file: Box<dyn BaselineFile>,
        audit: Arc<dyn AuditSink>,
        config: &Config,
        can_authenticate: bool,
    ) -> Self {
        let started_prompter = config.agent.prompter.clone();
        let mut inner = Inner {
            floor: None,
            stored: None,
            standing: Standing::NoBaseline,
            keys: BTreeMap::new(),
            approved_prompter: started_prompter.clone(),
            held_back: false,
            unwritten: false,
            sources_unvouched: false,
            first_run: false,
            vouched: BTreeSet::new(),
            accepted_warnings: BTreeSet::new(),
        };
        let read = file
            .read()
            .map_err(|error| {
                format!("(baseline): expected a file the agent may read | received: {error}")
            })
            .and_then(|text| text.map(|text| parse(&text)).transpose());
        match read {
            Ok(None) if !can_authenticate => inner.standing = Standing::NothingToVerifyWith,
            Ok(None) => {}
            Ok(Some(stored)) => {
                // Held to from the first moment and not believed until the MAC matches (see
                // the module docs): a file can only make it stricter, never looser. That
                // goes for a baseline nothing could ever check too: whether one can be is
                // worked out from the file, so a file that drops the vault and the
                // passphrases must not be what makes the baseline go away.
                inner.floor = Some(stored.approved.sealed_by(&stored.mac_key));
                inner.approved_prompter = None;
                if can_authenticate {
                    let what = match stored.mac_key.strip_prefix("key-file:") {
                        Some(fingerprint) => stored.approved.key_name(fingerprint).map_or_else(
                            || format!("the key file {fingerprint}"),
                            |name| format!("the key {name}"),
                        ),
                        None => "the vault".to_owned(),
                    };
                    inner.standing = Standing::Waiting { key_id: stored.mac_key.clone(), what };
                    inner.stored = Some(stored);
                } else {
                    inner.standing = Standing::NoKeyForBaseline;
                }
            }
            Err(why) => {
                audit.record(AuditEvent {
                    purpose: Some(why.clone()),
                    reason: Some("baseline-unreadable".to_owned()),
                    subject: Some(AUDIT_SUBJECT.to_owned()),
                    ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Refused)
                });
                inner.standing = Standing::Unusable(why);
            }
        }
        Self { file, audit, started_prompter, inner: Mutex::new(inner) }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `config` with the stricter of its settings and the baseline's. Unchanged when there
    /// is no baseline to hold it to.
    pub(crate) fn hold_back_config(&self, config: Config) -> Config {
        let inner = self.inner();
        let Some(Ok(approved)) = inner.floor.as_ref().map(Approved::settings) else {
            return config;
        };
        SecuritySettings::stricter(&approved, &SecuritySettings::of(&config)).applied_to(config)
    }

    /// The settings outside the keys the configuration in force is held to. `None` without
    /// a baseline, or with one whose settings do not parse.
    pub(crate) fn approved_settings(&self) -> Option<SecuritySettings> {
        self.inner().floor.as_ref().and_then(|floor| floor.settings().ok())
    }

    /// Whether the record in force is verified, the file loosens nothing, and the record
    /// lacks the source of a vault: one from a version that recorded none, to be sealed
    /// again with the sources in force, which the daemon does at the unlock that verifies it.
    pub(crate) fn needs_sources(&self) -> bool {
        let inner = self.inner();
        inner.standing == Standing::Verified
            && !inner.held_back
            && inner.floor.as_ref().is_some_and(|floor| !floor.records_every_source())
    }

    /// Holds each key file of `entries` to the policy the baseline records for it, or, for
    /// a key it does not know, to what an entry that sets nothing but its path gets.
    pub(crate) fn hold_back_entries(&self, entries: &mut [KeyEntry]) {
        let inner = self.inner();
        let Some(floor) = &inner.floor else { return };
        for entry in entries.iter_mut().filter(|entry| entry.kind == proto::KeySource::File) {
            let approved = floor.policy_for(&entry.public.fingerprint, &entry.name);
            entry.policy = stricter_policy(&approved, &entry.policy);
        }
    }

    /// Whether `config` and its key files `entries` ask for less than the baseline holds.
    /// Always false without one.
    pub(crate) fn is_loosened_by(&self, config: &Config, entries: &[KeyEntry]) -> bool {
        self.inner().floor.as_ref().is_some_and(|floor| floor.is_loosened_by(config, entries))
    }

    /// At start, with no baseline to hold the file to: takes what the file says as what is
    /// in force, to be recorded at the first unlock. With a baseline, or one that cannot be
    /// read or used, nothing changes: the user has not approved anything yet.
    ///
    /// `used_before` says whether anything on the device shows an earlier run; without,
    /// this is a first run (see [`VaultHistory`]).
    pub(crate) fn begin_unrecorded(
        &self,
        config: &Config,
        entries: &[KeyEntry],
        used_before: bool,
    ) {
        let mut inner = self.inner();
        if inner.standing == Standing::NoBaseline {
            inner.floor = Some(Approved::of(config, entries));
            inner.unwritten = true;
            inner.sources_unvouched = true;
            inner.first_run = !used_before;
        }
    }

    /// Notes that the user approved a dialog that warned that a vault reads `source`, in
    /// the words the dialog showed.
    pub(crate) fn note_accepted_warning(&self, source: &str) {
        self.inner().accepted_warnings.insert(source.to_owned());
    }

    /// Notes that the vault called `name`, which reads `source` in the dialogs' words, was
    /// unlocked while its source was unapproved. When the user approved a dialog that
    /// warned about that source, and no approved baseline vouches for the sources, the
    /// baseline this run writes records the vault; one written already is written again.
    /// True when the vault is recorded from now on.
    pub(crate) fn vouch_for(&self, name: &str, source: &str) -> bool {
        let mut inner = self.inner();
        if !inner.sources_unvouched
            || inner.first_run
            || !inner.accepted_warnings.contains(source)
            || !inner.vouched.insert(name.to_owned())
        {
            return false;
        }
        // A baseline that failed its MAC is never written as it stands: what it holds is
        // a forger's.
        if !inner.unwritten && inner.standing == Standing::Recorded {
            let written = self.write(&inner);
            inner.unwritten = !written;
        }
        true
    }

    /// Whether this is a first run: no baseline, and no trace of an earlier one.
    pub(crate) fn is_first_run(&self) -> bool {
        self.inner().first_run
    }

    /// Whether what the baseline says about the vault sources has been shown to be the
    /// user's: verified by its MAC, or approved in this run. A baseline read at start and
    /// not verified yet decides what the dialogs warn about, but a reload must not take
    /// its word, or a forged one would be approved, and sealed, unasked.
    pub(crate) fn sources_proven(&self) -> bool {
        let inner = self.inner();
        inner.first_run
            || (!inner.sources_unvouched
                && matches!(
                    inner.standing,
                    Standing::Verified
                        | Standing::Recorded
                        | Standing::Unrecorded
                        | Standing::Refused(_)
                ))
    }

    /// Whether a reload may take the vault called `name`, reading `source`, as approved:
    /// the sources are proven and the baseline names this one. Else the reload dialog
    /// lists the vault as added.
    pub(crate) fn approves_for_reload(&self, name: &str, source: &VaultSource) -> bool {
        self.sources_proven() && self.unapproved_source(name, source).is_none()
    }

    /// What the dialogs of the vault called `name`, which reads `source`, say about it
    /// before they take a password: `None` when the configuration the user last approved
    /// names that vault with that source, else what it reads now and, when that
    /// configuration named the vault, what it read there.
    ///
    /// A baseline read at start counts before its MAC is checked: it can be checked only
    /// by an unlock, and a forged one is caught by the first one (see `docs/security.md`).
    /// Nothing counts as approved with a baseline that cannot be read, once one failed its
    /// MAC, or without one on a device used before. On a first run nothing warns.
    pub(crate) fn unapproved_source(
        &self,
        name: &str,
        source: &VaultSource,
    ) -> Option<proto::UnapprovedVaultSource> {
        let inner = self.inner();
        if inner.first_run {
            return None;
        }
        let unapproved = |approved: Option<String>| {
            Some(proto::UnapprovedVaultSource {
                source: source_words(&source.identity()),
                approved,
            })
        };
        let settings = match &inner.floor {
            Some(floor) if !inner.sources_unvouched => floor.settings().ok(),
            _ => None,
        };
        let Some(settings) = settings.filter(|settings| settings.vaults.contains_key(name)) else {
            return unapproved(None);
        };
        match (settings.sources.get(name), settings.labels.get(name)) {
            (Some(known), _) if *known == source.identity() => None,
            (Some(known), _) => unapproved(Some(source_words(known))),
            // A record from before sources were recorded vouches for the label of the vault
            // whose key sealed it, and for nothing more.
            (None, Some(label)) if label == source.label() => None,
            (None, Some(label)) => unapproved(Some(label.clone())),
            (None, None) => unapproved(None),
        }
    }

    /// Takes `config` and the key files `entries` serve for it as what the user approved:
    /// a reload that loosened nothing or that they allowed. The prompter it names is
    /// approved with the rest, which is why a reload asks about one it has not seen.
    /// Written at once when a key is held to sign it, else at the next unlock.
    ///
    /// The vault sources `config` names count as approved from then on. A policy edit's
    /// [`ConfigBaseline::adopt_edited`] approves none: its dialog shows no vault.
    pub(crate) fn adopt(&self, config: &Config, entries: &[KeyEntry]) {
        let mut inner = self.inner();
        inner.approved_prompter.clone_from(&config.agent.prompter);
        inner.sources_unvouched = false;
        // From now on the approved file names the sources: no first run excuses any.
        inner.first_run = false;
        self.take_as_approved(inner, Approved::of(config, entries));
    }

    /// As [`ConfigBaseline::adopt`], for a policy edit. Its dialog shows the change to one
    /// key and nothing about the prompter, so the edit approves none: the prompter stays
    /// the one approved, in force and in what is signed, whatever `config` names.
    pub(crate) fn adopt_edited(&self, config: &Config, entries: &[KeyEntry]) {
        let inner = self.inner();
        let mut approved = Approved::of(config, entries);
        // The approved one, not the stored baseline's: that is not believed until its MAC
        // matches, and signing it here would launder it.
        approved.agent.prompter.clone_from(&inner.approved_prompter);
        self.take_as_approved(inner, approved);
    }

    fn take_as_approved(&self, mut inner: MutexGuard<'_, Inner>, approved: Approved) {
        inner.floor = Some(approved);
        inner.held_back = false;
        // A baseline that waits for its unlock keeps waiting: that unlock still checks its
        // MAC, and only then writes what was approved meanwhile. Else a forged baseline
        // that a reload took at its word would be sealed unchecked.
        if matches!(inner.standing, Standing::Waiting { .. }) {
            inner.unwritten = true;
            return;
        }
        inner.stored = None;
        let written = self.write(&inner);
        inner.unwritten = !written;
        inner.standing = match (&inner.standing, written) {
            (Standing::Verified | Standing::Refused(_), true) => Standing::Verified,
            (_, true) => Standing::Recorded,
            (Standing::NothingToVerifyWith, false) => Standing::NothingToVerifyWith,
            (Standing::NoKeyForBaseline, false) => Standing::NoKeyForBaseline,
            (_, false) => Standing::Unrecorded,
        };
    }

    /// Signs the floor with the key that signs and writes it. False when there is no key
    /// or the write failed.
    fn write(&self, inner: &Inner) -> bool {
        let Some(approved) = &inner.floor else { return false };
        // While no approved baseline vouches for the sources, only the vaults unlocked
        // through their warning go in: the others read as added at the next start.
        let approved = &if inner.sources_unvouched && !inner.first_run {
            approved.only_vaults(&inner.vouched)
        } else {
            approved.clone()
        };
        // The vault's key when there is one, else the first key file by fingerprint.
        let Some(key) =
            inner.keys.values().find(|key| key.is_vault()).or_else(|| inner.keys.values().next())
        else {
            return false;
        };
        let written = seal(key, approved)
            .and_then(|text| self.file.replace(&text).map_err(|error| error.to_string()));
        if let Err(why) = &written {
            diagnostics::warning(format_args!(
                "configuration baseline not written: (baseline): expected the file written | \
                 received: {why}"
            ));
        }
        written.is_ok()
    }

    /// Takes a key an unlock produced. It authenticates the baseline when it is the one
    /// the baseline names; it signs what the user approved while no key was held.
    ///
    /// A key that replaces a different one under the same id, while the baseline is
    /// trusted, is the vault's new master key: the baseline is sealed again with it at
    /// once, or the next start would find it sealed by a key that opens nothing.
    pub(crate) fn offer(&self, key: MacKey) -> Offer {
        let mut inner = self.inner();
        let id = key.id.clone();
        let rekeyed = inner.keys.get(&id).is_some_and(|held| held.bytes != key.bytes);
        inner.keys.insert(id.clone(), key);
        if rekeyed
            && !inner.unwritten
            && matches!(inner.standing, Standing::Verified | Standing::Recorded)
        {
            let written = self.write(&inner);
            inner.unwritten = !written;
            return if written { Offer::Recorded } else { Offer::Nothing };
        }
        // A baseline waiting for its unlock is checked before anything approved meanwhile
        // is written over it.
        if inner.unwritten && !matches!(inner.standing, Standing::Waiting { .. }) {
            let written = self.write(&inner);
            inner.unwritten = !written;
            if written {
                inner.standing = match inner.standing {
                    Standing::Verified | Standing::Refused(_) => Standing::Verified,
                    _ => Standing::Recorded,
                };
                return Offer::Recorded;
            }
            return Offer::Nothing;
        }
        let Standing::Waiting { key_id, .. } = &inner.standing else {
            return Offer::Nothing;
        };
        if *key_id != id {
            return Offer::Nothing;
        }
        let (Some(stored), Some(key)) = (&inner.stored, inner.keys.get(&id)) else {
            return Offer::Nothing;
        };
        let matches = mac_of(key, &stored.mac_key, &stored.approved)
            .is_ok_and(|mac| mac.verify_slice(&stored.mac).is_ok());
        if matches {
            inner.approved_prompter =
                inner.floor.as_ref().and_then(|floor| floor.agent.prompter.clone());
            inner.stored = None;
            inner.standing = Standing::Verified;
            // What a reload approved while the baseline waited, now that it is the user's.
            if inner.unwritten {
                let written = self.write(&inner);
                inner.unwritten = !written;
            }
            Offer::Verified
        } else {
            self.audit.record(AuditEvent {
                purpose: Some(format!(
                    "the baseline names {id} and its authentication code does not match"
                )),
                reason: Some("baseline-mac".to_owned()),
                subject: Some(AUDIT_SUBJECT.to_owned()),
                ..AuditEvent::new(AuditAction::Policy, AuditOutcome::Refused)
            });
            inner.stored = None;
            inner.sources_unvouched = true;
            inner.first_run = false;
            inner.standing = Standing::Tampered { key_id: id };
            Offer::Tampered
        }
    }

    /// Notes that the file loosens what the baseline holds and the user did not approve
    /// loading it: `summary` says why, for the status.
    pub(crate) fn refused(&self, summary: String) {
        let mut inner = self.inner();
        if inner.standing == Standing::Verified {
            inner.standing = Standing::Refused(summary);
        }
    }

    /// Whether the file loosens what is served and has not been approved.
    pub(crate) fn is_held_back(&self) -> bool {
        self.inner().held_back
    }

    /// Sets whether the file loosens what is served. [`ConfigBaseline::adopt`] clears it.
    pub(crate) fn set_held_back(&self, held_back: bool) {
        self.inner().held_back = held_back;
    }

    /// The prompter the user last approved: what the file may name without being asked.
    /// `None` is the bundled dialog.
    pub(crate) fn approved_prompter(&self) -> Option<String> {
        self.inner().approved_prompter.clone()
    }

    /// Whether the prompter the file named at start may be used: it is the approved one,
    /// or the file named none.
    pub(crate) fn prompter_trusted(&self) -> bool {
        self.started_prompter.is_none() || self.inner().approved_prompter == self.started_prompter
    }

    /// What to say about the baseline in the status.
    pub(crate) fn report(&self) -> Report {
        let inner = self.inner();
        let bundled_note = if self.started_prompter.is_some()
            && inner.approved_prompter != self.started_prompter
        {
            "; the dialog is the bundled chaveiro-prompt until then"
        } else {
            ""
        };
        let problem = |detail: &str| {
            Some(KeyProblem {
                kind: ProblemKind::Configuration,
                name: "configuration".to_owned(),
                message: detail.to_owned(),
            })
        };
        let (verified, detail, problem) = match &inner.standing {
            Standing::NoBaseline => (
                false,
                "not verified: there is no baseline of the configuration yet; the first unlock \
                 records one"
                    .to_owned(),
                None,
            ),
            Standing::NothingToVerifyWith => (
                false,
                "not verified: no key file with a passphrase and no vault to authenticate a \
                 baseline with; the configuration is served as the file says"
                    .to_owned(),
                None,
            ),
            Standing::NoKeyForBaseline => {
                let detail = format!(
                    "not verified: there is a baseline and no key file with a passphrase and no \
                     vault to authenticate it with, so each key is served with the stricter of \
                     the file and the baseline until `chaveiro reload` loads what you \
                     approve{bundled_note}"
                );
                (false, detail.clone(), problem(&detail))
            }
            Standing::Unusable(why) => {
                let detail = format!(
                    "not verified: the baseline cannot be used, so the configuration is served \
                     as the file says: {why}"
                );
                (false, detail.clone(), problem(&detail))
            }
            Standing::Waiting { what, .. } => (
                false,
                format!(
                    "not verified: waiting for the first unlock of {what}; until then each key \
                     is served with the stricter of the file and the baseline{bundled_note}"
                ),
                None,
            ),
            Standing::Tampered { key_id } => {
                let detail = format!(
                    "not verified: the baseline does not match its authentication code ({key_id}), \
                     so it or the key was changed; the stricter of the file and the baseline is \
                     served until `chaveiro reload` loads what you approve{bundled_note}"
                );
                (false, detail.clone(), problem(&detail))
            }
            // The MAC binds no generation, so "the last baseline this device kept" is as much
            // as it can say: see the module docs on replay.
            Standing::Verified => (
                true,
                format!(
                    "verified against the last baseline this device kept, at an unlock{bundled_note}"
                ),
                None,
            ),
            Standing::Recorded => (
                false,
                "not verified: the baseline was recorded in this run and checks the next start"
                    .to_owned(),
                None,
            ),
            Standing::Unrecorded => (
                false,
                "not verified: what you approved is recorded at the next unlock".to_owned(),
                None,
            ),
            Standing::Refused(summary) => {
                let detail = format!(
                    "matches the last baseline this device kept, but the file loosens what you \
                     approved ({summary}) and it was not loaded, so the stricter configuration is served; `chaveiro reload` asks \
                     again{bundled_note}"
                );
                (true, detail.clone(), problem(&detail))
            }
        };
        Report { verified, detail, problem }
    }
}

#[cfg(test)]
mod tests;
