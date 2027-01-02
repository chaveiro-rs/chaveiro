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
//! The name, fingerprint and policy of each key file and security key served, the settings a reload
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
use chaveiro_core::config::{
    Config, UpdateChannel, UpdateConfig, UpdateInstall, VaultConfig, VaultSource,
    default_file_key_policy,
};
use chaveiro_core::config_loosening::{SecuritySettings, VaultSettings};
use chaveiro_core::duration::{format_duration, parse_duration};
use chaveiro_core::engine::{Prompter, Protection};
use chaveiro_core::explanation::Explanation;
use chaveiro_core::policy::format_sign_session;
use chaveiro_core::policy::{Gate, KeyPolicy, OriginRule, PromptMode, RelockEvent};
use chaveiro_core::policy_change::{PolicyText, stricter_policy};
use chaveiro_core::secret::SecretBytes;
use chaveiro_core::source_words::{self, Fit};
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_prompt_proto as proto;
use chaveiro_proto::ProblemKind;
use chaveiro_ssh::agent::{Approver, AskOutcome, KeyEntry, PrompterSupports};
use chaveiro_ssh::key::{KeySource, UnlockError};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::diagnostics;
use crate::keys::KeyProblem;
use crate::vault::keepass::same_key_bytes;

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
    /// For a vault's key, the [`VaultSource::identity`] of the account that derived it. The
    /// id names the server or the database alone, so another account of the same server
    /// derives a key under the same id: this tells them apart. `None` for a key file's key.
    account: Option<String>,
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
        Self { id: Self::id_of_vault(source), account: None, bytes: derived }
    }

    /// This key, noted as derived by the account `identity` (see [`MacKey::account`]);
    /// `None` when the account is not known.
    pub(crate) fn with_account(mut self, identity: Option<String>) -> Self {
        self.account = identity;
        self
    }

    /// The account this key was derived by, for tests of what the daemon notes.
    #[cfg(test)]
    pub(crate) fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    /// The id of the key of the vault named `source`.
    pub(crate) fn id_of_vault(source: &str) -> String {
        format!("vault:{source}")
    }

    /// Another handle on the same key, wiped on its own drop.
    pub(crate) fn duplicate(&self) -> Self {
        Self { id: self.id.clone(), account: self.account.clone(), bytes: self.bytes.clone() }
    }

    /// The key of the key file with `fingerprint`, from its decrypted private key.
    pub(crate) fn of_key_file(fingerprint: &str, private_key: &[u8]) -> Option<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        // A 32-byte output is far below the HKDF limit, so this cannot fail.
        Hkdf::<Sha256>::new(None, private_key).expand(KEY_FILE_LABEL, bytes.as_mut_slice()).ok()?;
        Some(Self { id: format!("key-file:{fingerprint}"), account: None, bytes })
    }

    /// Whether a vault derived this key, and not a key file.
    pub(crate) fn is_vault(&self) -> bool {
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

    fn supports(&self) -> PrompterSupports {
        self.in_use().supports()
    }
}

/// Every dialog goes through this: it tells the baseline which warnings about a vault's
/// source the user approved a dialog past, the only way an unlock vouches for a source
/// (see [`ConfigBaseline::approve_warning`]).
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
        // The source by its identity, never by the words shown: those are cut to fit the
        // dialog, and another source may read the same (#323).
        let warned = request
            .unapproved_source
            .as_ref()
            .map(|source| source.identity.as_str())
            .filter(|identity| !identity.is_empty());
        self.inner.ask(request, cancelled, &mut |response| {
            let approved = response.decision == proto::Decision::Approve;
            let verdict = respond(response);
            // Only an answer that was applied: a wrong password approves nothing.
            if let Some(identity) = warned
                && approved
                && verdict == proto::Verdict::Accepted
            {
                self.baseline.approve_warning(identity);
            }
            verdict
        })
    }

    fn supports(&self) -> PrompterSupports {
        self.inner.supports()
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
    /// A record written before the setting existed has none, and approved no session.
    /// Left out while `off`, so such a record serializes as it did and its MAC holds.
    #[serde(default = "no_session", skip_serializing_if = "is_no_session")]
    sign_session: String,
}

fn no_session() -> String {
    "off".to_owned()
}

fn is_no_session(value: &str) -> bool {
    value == "off"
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
            sign_session: format_sign_session(policy.sign_session),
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
            sign_session: &self.sign_session,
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

/// `[window]`: the setting a reload compares. As [`ApprovedAgent::allow_screen_capture`],
/// a record without it approved the default, and one at the default is left out.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedWindow {
    auto_type: bool,
}

impl ApprovedWindow {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// For `skip_serializing_if`, which passes a reference.
fn is_false(value: &bool) -> bool {
    !*value
}

/// `[update]`, each value in the configuration's own syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovedUpdate {
    check: bool,
    channel: String,
    install: String,
}

impl Default for ApprovedUpdate {
    /// What a record without the table approved. Written out and not taken from
    /// [`UpdateConfig::default`], whose channel depends on the version of the build: a record
    /// has to mean the same, and serialize the same for its MAC, after an update.
    fn default() -> Self {
        Self::of(&UpdateConfig {
            check: true,
            channel: UpdateChannel::Stable,
            install: UpdateInstall::Ask,
        })
    }
}

impl ApprovedUpdate {
    fn of(update: &UpdateConfig) -> Self {
        Self {
            check: update.check,
            channel: update.channel.as_str().to_owned(),
            install: update.install.as_str().to_owned(),
        }
    }

    /// For `skip_serializing_if`: a record at those values serializes as it did before the
    /// table existed, so its MAC, computed over the serialization, holds.
    fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn to_config(&self) -> Result<UpdateConfig, String> {
        Ok(UpdateConfig {
            check: self.check,
            channel: self
                .channel
                .parse()
                .map_err(|message| format!("(update.channel): {message}"))?,
            install: self
                .install
                .parse()
                .map_err(|message| format!("(update.install): {message}"))?,
        })
    }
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
    /// `quick_unlock_login_password`. A record written before the setting existed has none,
    /// and approved the default: fingerprints only. Left out while `false`, so such a record
    /// serializes as it did and its MAC, computed over the serialization, holds.
    #[serde(default, skip_serializing_if = "is_false")]
    quick_unlock_login_password: bool,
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
            quick_unlock_login_password: settings.quick_unlock_login_password,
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
            quick_unlock_login_password: self.quick_unlock_login_password,
        })
    }
}

/// The security-relevant configuration the user approved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approved {
    keys: Vec<ApprovedKey>,
    agent: ApprovedAgent,
    /// `[window]`.
    #[serde(default, skip_serializing_if = "ApprovedWindow::is_default")]
    window: ApprovedWindow,
    /// `[update]`. A record written before the table existed has none, and approved the
    /// values of [`ApprovedUpdate::default`]; one at those values is left out, so it
    /// serializes as it did.
    #[serde(default, skip_serializing_if = "ApprovedUpdate::is_default")]
    update: ApprovedUpdate,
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
                .filter(|entry| entry.kind.policy_is_in_file())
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
            window: ApprovedWindow { auto_type: settings.auto_type },
            update: ApprovedUpdate::of(&settings.update),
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

    /// Keeps a record of each key of `before` that did not load now, its file being away,
    /// while `config` has a policy for its entry: the stricter of the two, which the file is
    /// compared with once the key is back. Of a `before` that is not `the_users`, which
    /// anyone may have written, only what is stricter than the default counts.
    fn keep_missing(&mut self, before: &Self, the_users: bool, config: &Config) {
        for known in &before.keys {
            let loaded =
                |key: &ApprovedKey| key.name == known.name || key.fingerprint == known.fingerprint;
            let entry = config.keys.iter().find(|entry| entry.name == known.name);
            let Some(wanted) = entry.and_then(|entry| entry.source.own_policy()) else { continue };
            if self.keys.iter().any(loaded) {
                continue;
            }
            let mut approved = before.policy_for(&known.fingerprint, &known.name);
            if !the_users {
                approved = stricter_policy(&default_file_key_policy(), &approved);
            }
            let policy = ApprovedPolicy::of(&stricter_policy(&approved, wanted));
            self.keys.push(ApprovedKey { policy, ..known.clone() });
        }
    }

    /// Records that the vault called `name` reads `identity`, keeping the settings it was
    /// approved with. False when this record has no such vault: its settings were never
    /// approved, and a source alone cannot stand for them.
    fn name_source(&mut self, name: &str, identity: &str) -> bool {
        let vault = if name == VaultConfig::DEFAULT_NAME {
            self.vault.as_mut()
        } else {
            self.vaults.get_mut(name)
        };
        let Some(vault) = vault else { return false };
        vault.source = Some(identity.to_owned());
        vault.sealed_label = None;
        true
    }

    /// This record with only the vaults `keep` keeps; the others then read as added.
    fn only_vaults_where(&self, keep: impl Fn(&str, &ApprovedVault) -> bool) -> Self {
        let mut approved = self.clone();
        if approved.vault.as_ref().is_some_and(|vault| !keep(VaultConfig::DEFAULT_NAME, vault)) {
            approved.vault = None;
        }
        approved.vaults.retain(|name, vault| keep(name, vault));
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
            auto_type: self.window.auto_type,
            update: self.update.to_config()?,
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
        entries.iter().filter(|entry| entry.kind.policy_is_in_file()).any(|entry| {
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

/// The keys a comparison saw, each by its fingerprint with the policy it had then: what the
/// user approved, or was not asked about because it loosens nothing. See
/// [`ConfigBaseline::hold_back_uncompared`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ComparedKeys(pub(crate) Vec<(String, KeyPolicy)>);

impl ComparedKeys {
    /// The keys `entries`, with the policies the file gives them.
    pub(crate) fn of(entries: &[KeyEntry]) -> Self {
        let key = |entry: &KeyEntry| (entry.public.fingerprint.clone(), entry.policy.clone());
        Self(entries.iter().map(key).collect())
    }

    /// Takes `policy` as the only one seen for the key `fingerprint`, or none at all.
    pub(crate) fn replace(&mut self, fingerprint: &str, policy: Option<&KeyPolicy>) {
        self.0.retain(|(key, _)| key != fingerprint);
        self.0.extend(policy.map(|policy| (fingerprint.to_owned(), policy.clone())));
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

/// A baseline of `config` sealed with made-up bytes under the key id `key_id`: what a
/// program that cannot know the user's keys writes to forge one.
#[cfg(test)]
pub(crate) fn forged_baseline(config: &Config, key_id: &str) -> String {
    let key = MacKey { id: key_id.to_owned(), account: None, bytes: Zeroizing::new([7; 32]) };
    seal(&key, &Approved::of(config, &[])).expect("(forged baseline): expected it sealed")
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

/// What a baseline names for a vault: a source by its identity, or, in a baseline older
/// than recorded sources, the label of the vault whose key sealed it.
enum ApprovedSource {
    Identity(String),
    Label(String),
}

/// A vault source as [`VaultSource::identity`] writes it, in the words a dialog shows, as
/// [`VaultSource::words`] gives them: the server and, in brackets, the account
/// (`vault.example.com (ana@example.com)`), or the database path. An identity of a kind
/// this build does not know is shown cleaned, as a path is.
pub(crate) fn source_words(identity: &str, fit: Fit) -> String {
    if let Some(path) = identity.strip_prefix("keepass ") {
        return source_words::database_words(path, fit);
    }
    if let Some(rest) = identity.strip_prefix("bitwarden ") {
        // The server is a URL, which holds no space; the email follows it, empty when the
        // file names none.
        return match rest.split_once(' ') {
            Some((server, email)) => source_words::bitwarden_source_words(server, Some(email), fit),
            None => source_words::bitwarden_source_words(rest, None, fit),
        };
    }
    source_words::database_words(identity, fit)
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
        /// That key in words: the vault, or the name of the key file.
        what: Explanation,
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

/// Whether the floor of `inner` is what the user approved, or a file taken as written at a
/// first run, and not a baseline that nothing has verified. One approved in this run and
/// not written yet is the user's, whatever the baseline on disk is.
const fn floor_is_the_users(inner: &Inner) -> bool {
    inner.unwritten
        || matches!(
            inner.standing,
            Standing::NoBaseline
                | Standing::Verified
                | Standing::Recorded
                | Standing::Unrecorded
                | Standing::Refused(_)
        )
}

/// What the baseline says to `chaveiro status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Report {
    /// Whether the configuration in force was checked against an authenticated baseline.
    pub(crate) verified: bool,
    /// Why it was or was not, in words.
    pub(crate) detail: String,
    /// [`detail`](Self::detail) as a reason a client words in its own language.
    pub(crate) explanation: Explanation,
    /// What to show among the problems, for a baseline that is wrong or a file the user
    /// has not approved.
    pub(crate) problem: Option<KeyProblem>,
}

/// The vault a terminal approval of a vault source asks the master password of: the one
/// whose key verified the baseline in this run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Sealing {
    /// Its name in the configuration.
    pub(crate) vault: String,
}

/// Why no vault can vouch, at a terminal, for a source (see [`ConfigBaseline::sealing`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SealingRefusal {
    /// This run verified no baseline: there is none, or this run wrote the one it has.
    NoBaseline,
    /// A baseline waits for the first unlock of the key (in words) that checks it.
    NotYetVerified(String),
    /// The baseline does not match its authentication code.
    Tampered,
    /// A baseline is there and nothing the agent serves could authenticate it, or the file
    /// is not one this build reads.
    Unusable,
    /// A key file's passphrase verified it, or a vault that is not the one this start
    /// names: there is no master password of the account to ask for.
    SealedByKeyFile,
}

impl SealingRefusal {
    /// The reason the audit log and the control channel give.
    pub(crate) const REASON: &'static str = "baseline-not-verified";

    /// What was found, in `expected | received` words after the expectation.
    pub(crate) fn received(&self) -> String {
        match self {
            Self::NoBaseline => "no baseline of the configuration that an unlock of this run \
                                 verified"
                .to_owned(),
            Self::NotYetVerified(what) => {
                format!("a baseline that waits for the first unlock of {what}; unlock it first")
            }
            Self::Tampered => "a baseline that does not match its authentication code".to_owned(),
            Self::Unusable => {
                "a baseline that nothing the agent serves can authenticate".to_owned()
            }
            Self::SealedByKeyFile => {
                "a baseline that a key file's passphrase verified, with no vault whose master \
                 password could be asked for"
                    .to_owned()
            }
        }
    }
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
    /// True when this start found no baseline and nothing on the device shows an earlier
    /// run (see [`device_used_before`](crate::daemon)): every source is trusted, and the
    /// first unlock records the file as it stands. Decided once for the device.
    first_run: bool,
    /// The settings of a baseline whose MAC this run verified: the sources it names are
    /// trusted. What a reload approved later does not change it.
    verified: Option<SecuritySettings>,
    /// The key that verified `verified`, as it was then: a rekeyed vault replaces what
    /// `keys` holds under its id, and this one stays what the baseline was checked with.
    /// What a terminal approval of a vault source checks a master password against (see
    /// [`ConfigBaseline::sealing`]). Set together with `verified`.
    verified_by: Option<MacKey>,
    /// The (vault name, source identity) pairs a dialog of this run named and the user
    /// approved: a reload that listed the vault, or a dialog that warned about its source
    /// and was approved. Trusted for the rest of the run, whatever the baseline does.
    approved_sources: BTreeSet<(String, String)>,
    /// The ids of the keys this run can produce: the key of the vault that seals the
    /// baseline, and of each key file with a passphrase. A baseline that waits for another
    /// one is never checked, which the status says.
    expected_keys: Option<BTreeSet<String>>,
    /// The vault whose unlock checks a baseline that waits for its key, by name, with the
    /// id of that key: the default vault, or the first.
    checking_vault: Option<(String, String)>,
    /// The sources, by [`VaultSource::identity`], of warnings the user approved since the
    /// daemon last looked: it approves each vault reading one of them that is now unlocked
    /// (see [`ConfigBaseline::take_approved_warnings`]).
    approved_warnings: BTreeSet<String>,
    /// What each vault reads, by name, as the configuration said at start: the one source
    /// an approval may name in the baseline for it.
    configured_sources: BTreeMap<String, String>,
    /// A source an approval named in the floor while the baseline waited for its unlock:
    /// written by the offer that verifies it, since a source change loosens nothing and
    /// would not be written otherwise.
    sources_unwritten: bool,
}

/// Whether the vault called `name`, reading `identity` (or, for a record from before
/// sources were recorded, named by `label`), is trusted: see [`ConfigBaseline::trusts`].
fn trusts(inner: &Inner, name: &str, identity: Option<&str>, label: Option<&str>) -> bool {
    if inner.first_run {
        return true;
    }
    if identity.is_some_and(|identity| {
        inner.approved_sources.contains(&(name.to_owned(), identity.to_owned()))
    }) {
        return true;
    }
    let Some(verified) = &inner.verified else { return false };
    match (verified.sources.get(name), verified.labels.get(name)) {
        (Some(known), _) => identity == Some(known.as_str()),
        // A record from before sources were recorded names the label alone.
        (None, Some(known)) => {
            label.or_else(|| identity.and_then(label_of_identity)) == Some(known)
        }
        (None, None) => false,
    }
}

/// Whether a key derived by the account `identity` (see [`MacKey::account`]) may take the
/// baseline over when it replaces another under the same id (#375). The id names the server
/// or the database alone, so a different key under it may come from another account: only
/// one the baseline names, or the user approved in a dialog, may seal it again. A key that
/// names no account never may, short of a first run, which approved nothing yet.
///
/// Only what concerns the vault whose key this is counts: its name is the one the start
/// expects that key from (see `checking_vault`), and a key that no vault is expected to
/// produce is vouched for by nothing. Emails compare as [`normalised_email`] writes them.
fn account_may_reseal(inner: &Inner, key_id: &str, identity: Option<&str>) -> bool {
    if inner.first_run {
        return true;
    }
    // An empty email matches whoever logs in: it names no account.
    let Some(identity) = identity.filter(|identity| names_an_account(identity)) else {
        return false;
    };
    let Some(name) = inner
        .checking_vault
        .as_ref()
        .filter(|(_, expected_id)| expected_id == key_id)
        .map(|(name, _)| name)
    else {
        return false;
    };
    let identity = normalised_identity(identity);
    if inner
        .approved_sources
        .iter()
        .any(|(vault, approved)| vault == name && normalised_identity(approved) == identity)
    {
        return true;
    }
    let Some(verified) = &inner.verified else { return false };
    // A record from before sources were recorded names the server (or the path) alone, which
    // says nothing of the account: it vouches for no Bitwarden account. A database has none.
    match verified.sources.get(name) {
        Some(known) => normalised_identity(known) == identity,
        None => {
            identity.starts_with("keepass ")
                && verified
                    .labels
                    .get(name)
                    .is_some_and(|known| label_of_identity(&identity) == Some(known.as_str()))
        }
    }
}

/// An email as the account compares it, as the KDF takes it as a salt: trimmed and in
/// lowercase. Only that: the workspace has no Unicode normalization, so two spellings of
/// one character stay two accounts, which errs towards refusing a reseal.
fn normalised_email(email: &str) -> String {
    email.trim().to_lowercase()
}

/// `identity` with the email of a Bitwarden account in the form of [`normalised_email`], so
/// two spellings of one account compare equal; anything else as it is.
fn normalised_identity(identity: &str) -> String {
    match identity.strip_prefix("bitwarden ").and_then(|rest| rest.split_once(' ')) {
        Some((server, email)) => format!("bitwarden {server} {}", normalised_email(email)),
        None => identity.to_owned(),
    }
}

/// Whether `identity`, as [`VaultSource::identity`] writes it, names an account: a
/// Bitwarden source with an empty email names none.
fn names_an_account(identity: &str) -> bool {
    match identity.strip_prefix("bitwarden ") {
        Some(rest) => rest.split_once(' ').is_some_and(|(_, email)| !email.trim().is_empty()),
        None => true,
    }
}

/// The identity of the account that unlocked the vault reading `source`, whose server
/// session is held by `actual_email`: not what the configuration says, since a login may
/// name another account than the file's (or the file may name none). `None` when the
/// session names no account.
pub(crate) fn account_identity(source: &VaultSource, actual_email: &str) -> Option<String> {
    match source {
        VaultSource::Bitwarden { server, email } => {
            let actual = normalised_email(actual_email);
            if actual.is_empty() {
                return None;
            }
            // Compared as normalised, so the file's `Ana@x` and the server's `ana@x` are one
            // account; the identity keeps the file's words when it names that account.
            if email.as_deref().is_some_and(|named| normalised_email(named) == actual) {
                return Some(source.identity());
            }
            Some(format!("bitwarden {server} {actual}"))
        }
        VaultSource::KeePass { .. } => Some(source.identity()),
    }
}

/// The label within what [`VaultSource::identity`] writes: the server of a Bitwarden
/// account (`bitwarden <server> <email>`), the path of a KeePass database.
fn label_of_identity(identity: &str) -> Option<&str> {
    if let Some(rest) = identity.strip_prefix("bitwarden ") {
        return rest.split(' ').next();
    }
    identity.strip_prefix("keepass ")
}

/// The baseline of the configuration and what a restart does with it. See the module docs.
pub(crate) struct ConfigBaseline {
    file: Box<dyn BaselineFile>,
    audit: Arc<dyn AuditSink>,
    /// `agent.prompter` as the file wrote it at start: the one that is used once approved.
    started_prompter: Option<String>,
    inner: Mutex<Inner>,
    /// What runs once the user approved a warned dialog: the daemon's look at the vaults,
    /// which approves the one unlocked and refreshes every dialog's warning.
    on_approved_warning: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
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
        let inner = Self::read(&*file, &audit, config, can_authenticate);
        let on_approved_warning = Mutex::new(None);
        Self { file, audit, started_prompter, inner: Mutex::new(inner), on_approved_warning }
    }

    /// The state an agent that starts with `config` takes from the baseline `file` holds.
    fn read(
        file: &dyn BaselineFile,
        audit: &Arc<dyn AuditSink>,
        config: &Config,
        can_authenticate: bool,
    ) -> Inner {
        let mut inner = Inner {
            floor: None,
            stored: None,
            standing: Standing::NoBaseline,
            keys: BTreeMap::new(),
            approved_prompter: config.agent.prompter.clone(),
            held_back: false,
            unwritten: false,
            first_run: false,
            verified: None,
            verified_by: None,
            approved_sources: BTreeSet::new(),
            expected_keys: None,
            checking_vault: None,
            approved_warnings: BTreeSet::new(),
            configured_sources: config
                .vaults
                .iter()
                .map(|vault| (vault.name.clone(), vault.source.identity()))
                .collect(),
            sources_unwritten: false,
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
                            || Explanation::TheKeyFile { fingerprint: fingerprint.to_owned() },
                            |name| Explanation::TheKey { name: name.to_owned() },
                        ),
                        None => Explanation::TheVault,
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
                // Nothing was approved that the agent can read: the file's prompter is not
                // believed either.
                inner.approved_prompter = None;
                inner.standing = Standing::Unusable(why);
            }
        }
        inner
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
        for entry in entries.iter_mut().filter(|entry| entry.kind.policy_is_in_file()) {
            let approved = floor.policy_for(&entry.public.fingerprint, &entry.name);
            entry.policy = stricter_policy(&approved, &entry.policy);
        }
    }

    /// As [`ConfigBaseline::hold_back_entries`], for the key files of `entries` that are not
    /// among those `compared`: a file that was away while the configuration was compared, or
    /// another key at its path. Nobody was asked about its policy, so without a baseline it
    /// gets what an entry that sets nothing but its path gets.
    pub(crate) fn hold_back_uncompared(&self, entries: &mut [KeyEntry], compared: &ComparedKeys) {
        let inner = self.inner();
        for entry in entries.iter_mut().filter(|entry| entry.kind.policy_is_in_file()) {
            let fingerprint = &entry.public.fingerprint;
            if compared.0.iter().any(|(key, policy)| key == fingerprint && *policy == entry.policy)
            {
                continue;
            }
            let approved = inner.floor.as_ref().map_or_else(default_file_key_policy, |floor| {
                floor.policy_for(fingerprint, &entry.name)
            });
            let held = stricter_policy(&approved, &entry.policy);
            if held != entry.policy {
                diagnostics::warning(format_args!(
                    "(keys.{}): expected a policy the user was asked about | received: one of a \
                     key that was not there when the file was compared; the key is served \
                     stricter until `chaveiro reload` asks",
                    entry.name
                ));
                entry.policy = held;
            }
        }
    }

    /// Whether `config` and its key files `entries` ask for less than the baseline holds.
    /// Always false without one.
    pub(crate) fn is_loosened_by(&self, config: &Config, entries: &[KeyEntry]) -> bool {
        self.inner().floor.as_ref().is_some_and(|floor| floor.is_loosened_by(config, entries))
    }

    /// At start: notes which keys `expected_keys` this run can produce and whether anything
    /// on the device shows an earlier run (`used_before`). With no baseline to hold the file
    /// to, takes what the file says as what is in force, to be recorded at the first
    /// unlock. Without a trace of an earlier run that is a first run; with one, the
    /// baseline went missing, or the file names nothing to check one with any more, and the
    /// prompter it names is not believed. With a baseline, or one that cannot be read or
    /// used, nothing else changes.
    pub(crate) fn begin(
        &self,
        config: &Config,
        entries: &[KeyEntry],
        used_before: bool,
        expected_keys: BTreeSet<String>,
        checking_vault: Option<(String, String)>,
    ) {
        let mut inner = self.inner();
        inner.expected_keys = Some(expected_keys);
        inner.checking_vault = checking_vault;
        if matches!(inner.standing, Standing::NoBaseline | Standing::NothingToVerifyWith)
            && used_before
        {
            inner.approved_prompter = None;
        }
        if inner.standing == Standing::NoBaseline {
            let mut approved = Approved::of(config, entries);
            // Recorded as approved, the file's would be believed at the next start.
            approved.agent.prompter.clone_from(&inner.approved_prompter);
            inner.floor = Some(approved);
            inner.unwritten = true;
            inner.first_run = !used_before;
        }
    }

    /// The daemon takes `vault`, the first of a file that named none, while it runs, in
    /// `config`. True when a baseline is there and no key has checked it: it is then read again as
    /// [`ConfigBaseline::start`] reads it for that file, and the caller applies the file as
    /// a start does, so that the next unlock finds what it would find after a restart. What
    /// was approved in a dialog of this run stays approved. With no baseline, the vault is
    /// what one can be checked with from now on, and the setup's comparison is what approves
    /// the file.
    pub(crate) fn first_vault_added(&self, config: &Config, vault: &VaultConfig) -> bool {
        let mut inner = self.inner();
        if matches!(inner.standing, Standing::NoKeyForBaseline | Standing::Waiting { .. }) {
            let mut read = Self::read(&*self.file, &self.audit, config, true);
            read.keys = std::mem::take(&mut inner.keys);
            read.approved_sources = std::mem::take(&mut inner.approved_sources);
            *inner = read;
            return true;
        }
        if inner.standing == Standing::NothingToVerifyWith {
            inner.standing = Standing::NoBaseline;
        }
        // A baseline of this run, checked or written with a key file: the vault joins it.
        inner.configured_sources.insert(vault.name.clone(), vault.source.identity());
        let key_id = MacKey::id_of_vault(vault.source.label());
        inner.expected_keys.get_or_insert_default().insert(key_id.clone());
        inner.checking_vault = Some((vault.name.clone(), key_id));
        false
    }

    /// Whether this is a first run: no baseline, and no trace of an earlier one.
    pub(crate) fn is_first_run(&self) -> bool {
        self.inner().first_run
    }

    /// Whether this run verified a baseline's MAC.
    #[cfg(test)]
    pub(crate) fn has_verified(&self) -> bool {
        self.inner().verified.is_some()
    }

    /// Whether the vault called `name`, reading `source`, is trusted: the one rule every
    /// warning and every write follows. A source is trusted on a first run; when a
    /// baseline whose MAC this run verified names it; or when a dialog of this run named
    /// that vault with that source and the user approved it.
    pub(crate) fn trusts(&self, name: &str, source: &VaultSource) -> bool {
        trusts(&self.inner(), name, Some(&source.identity()), Some(source.label()))
    }

    /// Notes that a dialog the user approved named the vault called `name` with `identity`:
    /// a reload that listed it, or a warning about it. The baseline names that source from
    /// now on where it already names the vault (the floor keeps the old one otherwise, so
    /// no later write would carry the new), and is written at once when it already was in
    /// this run, so the next start finds it approved too (#374). Returns whether the
    /// baseline on disk names it now; a vault the baseline never knew is trusted for this
    /// run only, since its settings were never approved. Only the source the vault reads
    /// is ever named: another identity under its name is trusted for the run and recorded
    /// nowhere. While the baseline waits for its unlock, the write is left to the offer
    /// that verifies it.
    pub(crate) fn approve_source(&self, name: &str, identity: &str) -> bool {
        let mut inner = self.inner();
        inner.approved_sources.insert((name.to_owned(), identity.to_owned()));
        let configured = inner.configured_sources.get(name).is_some_and(|read| read == identity);
        let named = configured
            && inner.floor.as_mut().is_some_and(|floor| floor.name_source(name, identity));
        if !named {
            return false;
        }
        if matches!(inner.standing, Standing::Waiting { .. }) {
            inner.sources_unwritten = true;
            return false;
        }
        // A verified baseline whose file this run refused to load is still the one on
        // disk: what the user approved here is a source, not that file.
        if inner.unwritten
            || !matches!(
                inner.standing,
                Standing::Recorded | Standing::Verified | Standing::Refused(_)
            )
        {
            return false;
        }
        let written = self.write(&inner);
        inner.unwritten = !written;
        written
    }

    /// The vault whose master password a terminal approval of a vault source may ask for:
    /// the one whose key verified the baseline in this run. Without that there is nothing
    /// the agent knows to be the user's to check a password against, so the terminal has no
    /// way to tell the user from a program that answers it (see [`Sealing`]).
    pub(crate) fn sealing(&self) -> Result<Sealing, SealingRefusal> {
        let inner = self.inner();
        let Some(verifier) = &inner.verified_by else {
            return Err(match &inner.standing {
                Standing::Waiting { what, .. } => SealingRefusal::NotYetVerified(what.english()),
                Standing::Tampered { .. } => SealingRefusal::Tampered,
                Standing::Unusable(_) | Standing::NoKeyForBaseline => SealingRefusal::Unusable,
                // Nothing before this run was there to check, or what is there was written by
                // this run: a start that found no baseline has nothing to vouch for a source.
                _ => SealingRefusal::NoBaseline,
            });
        };
        if !verifier.is_vault() {
            return Err(SealingRefusal::SealedByKeyFile);
        }
        match &inner.checking_vault {
            Some((vault, key_id)) if *key_id == verifier.id => Ok(Sealing { vault: vault.clone() }),
            // Verified by a vault that is not the one this start expects: only the expected
            // one is taken to be the user's account.
            _ => Err(SealingRefusal::SealedByKeyFile),
        }
    }

    /// Whether `derived`, the key a master password makes, is the very key that verified
    /// the baseline. The comparison takes the same time whatever the bytes; nothing is kept.
    pub(crate) fn is_the_verifying_key(&self, derived: &[u8; 32]) -> bool {
        let inner = self.inner();
        let Some(verifier) = &inner.verified_by else { return false };
        same_key_bytes(&verifier.bytes, derived)
    }

    /// Whether the baseline this run verified names `identity` as what the vault called
    /// `name` reads, and nothing the user approved since stands in for that.
    pub(crate) fn names_verified(&self, name: &str, identity: &str) -> bool {
        self.inner()
            .verified
            .as_ref()
            .and_then(|verified| verified.sources.get(name))
            .is_some_and(|known| known == identity)
    }

    /// The words that show the user the vault called `name` reading `identity`, whole, and
    /// the source the baseline this run verified names for it, in words that read apart
    /// from the first however alike the two sources look. `None` for a vault the baseline
    /// does not name, or names by its label alone.
    pub(crate) fn words_of_approval(&self, name: &str, identity: &str) -> (String, Option<String>) {
        let whole = |identity: &str, fit: Fit| source_words(identity, fit.max(Fit::Whole));
        let inner = self.inner();
        let known = inner.verified.as_ref().and_then(|verified| verified.sources.get(name));
        match known {
            Some(known) => {
                let (shown, approved) = source_words::shown_apart(
                    (identity, |fit| whole(identity, fit)),
                    (known, |fit| whole(known, fit)),
                );
                (shown, Some(approved))
            }
            None => (whole(identity, Fit::Whole), None),
        }
    }

    /// Sets what runs once the user approved a warned dialog.
    pub(crate) fn on_approved_warning(&self, run: Box<dyn Fn() + Send + Sync>) {
        *self.on_approved_warning.lock().unwrap_or_else(PoisonError::into_inner) = Some(run);
    }

    /// Notes that the user approved a dialog that warned about the source `identity` (see
    /// [`VaultSource::identity`]), and that the answer was applied. Which vault it was is
    /// decided by the daemon: the one reading that source that the answer unlocked.
    pub(crate) fn approve_warning(&self, identity: &str) {
        self.inner().approved_warnings.insert(identity.to_owned());
        if let Some(run) = &*self.on_approved_warning.lock().unwrap_or_else(PoisonError::into_inner)
        {
            run();
        }
    }

    /// The source identities of the warnings approved since the last call.
    pub(crate) fn take_approved_warnings(&self) -> BTreeSet<String> {
        std::mem::take(&mut self.inner().approved_warnings)
    }

    /// Whether the dialog of a local unlock of the vault called `name`, reading `source`,
    /// may skip the warning: the baseline read at start, not checked yet, names that vault
    /// with that source, and waits for the key this very unlock produces, so the unlock
    /// checks it. Only a secret that stays on the device may go to such a dialog: an
    /// unlock from the cache, never a login or a database written.
    pub(crate) fn unlock_checks_the_floor(&self, name: &str, source: &VaultSource) -> bool {
        let inner = self.inner();
        let Standing::Waiting { key_id, .. } = &inner.standing else { return false };
        if inner.checking_vault.as_ref() != Some(&(name.to_owned(), key_id.clone())) {
            return false;
        }
        inner.floor.as_ref().and_then(|floor| floor.settings().ok()).is_some_and(|settings| {
            match settings.sources.get(name) {
                Some(known) => *known == source.identity(),
                // A record from before sources were recorded names the label alone.
                None => settings.labels.get(name).is_some_and(|known| known == source.label()),
            }
        })
    }

    /// What the dialogs of the vault called `name`, which reads `source`, say about it
    /// before they take a password: `None` for a trusted source (see
    /// [`ConfigBaseline::trusts`]), else what it reads now and what the baseline names.
    ///
    /// A baseline read at start and not checked yet does not count: only the dialog of a
    /// local unlock may take its word (see [`ConfigBaseline::unlock_checks_the_floor`]).
    pub(crate) fn unapproved_source(
        &self,
        name: &str,
        source: &VaultSource,
    ) -> Option<proto::UnapprovedVaultSource> {
        let inner = self.inner();
        let (identity, label) = (source.identity(), source.label());
        if trusts(&inner, name, Some(&identity), Some(label)) {
            return None;
        }
        let floor = inner.floor.as_ref().and_then(|floor| floor.settings().ok());
        let named = |settings: &SecuritySettings| {
            settings.vaults.contains_key(name).then(|| {
                settings
                    .sources
                    .get(name)
                    .map(|known| (known == &identity, ApprovedSource::Identity(known.clone())))
                    .or_else(|| {
                        settings
                            .labels
                            .get(name)
                            .map(|known| (known == label, ApprovedSource::Label(known.clone())))
                    })
            })
        };
        let in_floor = floor.as_ref().and_then(named).flatten();
        // The baseline read at start names this very source but is not checked yet: the
        // dialogs say that, not that no configuration names it.
        let unverified = inner.verified.is_none()
            && matches!(inner.standing, Standing::Waiting { .. })
            && in_floor.as_ref().is_some_and(|(same, _)| *same);
        // What was approved: the verified baseline's, else the floor's.
        let approved = inner
            .verified
            .as_ref()
            .and_then(named)
            .flatten()
            .or(in_floor)
            .filter(|(same, _)| !same)
            .map(|(_, approved)| approved);
        let reads_now = (identity.as_str(), |fit| source_words(&identity, fit));
        // The two lines read apart however alike the sources look (#339): cut, else whole,
        // else spelled out.
        // The audit log's words start whole.
        let recorded = (identity.as_str(), |fit: Fit| source_words(&identity, fit.max(Fit::Whole)));
        let (shown, approved, audit_words) = match &approved {
            None => (source_words(&identity, Fit::Cut), None, None),
            Some(ApprovedSource::Identity(known)) => {
                let (shown, approved) =
                    source_words::shown_apart(reads_now, (known, |fit| source_words(known, fit)));
                let audit = source_words::shown_apart(
                    recorded,
                    (known, |fit: Fit| source_words(known, fit.max(Fit::Whole))),
                );
                (shown, Some(approved), Some(audit))
            }
            // A label, from a baseline older than recorded sources, is written whole.
            Some(ApprovedSource::Label(known)) => {
                let (shown, approved) =
                    source_words::shown_apart(reads_now, (known, |_| known.clone()));
                let audit = source_words::shown_apart(recorded, (known, |_| known.clone()));
                (shown, Some(approved), Some(audit))
            }
        };
        Some(proto::UnapprovedVaultSource {
            source: shown,
            audit_words,
            approved,
            unverified,
            identity,
        })
    }

    /// Takes `config` and the key files `entries` serve for it as what the user approved:
    /// a reload that loosened nothing or that they allowed. The prompter it names is
    /// approved with the rest, which is why a reload asks about one it has not seen.
    /// Written at once when a key is held to sign it, else at the next unlock.
    ///
    /// The reload dialog listed every vault not trusted, so every vault `config` names is
    /// approved. A policy edit's [`ConfigBaseline::adopt_edited`] approves none.
    pub(crate) fn adopt(&self, config: &Config, entries: &[KeyEntry]) {
        let mut inner = self.inner();
        inner.approved_prompter.clone_from(&config.agent.prompter);
        for vault in &config.vaults {
            inner.approved_sources.insert((vault.name.clone(), vault.source.identity()));
        }
        self.take_as_approved(inner, config, Approved::of(config, entries));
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
        self.take_as_approved(inner, config, approved);
    }

    /// The policy the user approved for the key `fingerprint`, when what this run holds the
    /// file to is known to be theirs: a baseline not verified does not count.
    pub(crate) fn approved_policy(&self, fingerprint: &str) -> Option<KeyPolicy> {
        let inner = self.inner();
        let floor = inner.floor.as_ref().filter(|_| floor_is_the_users(&inner))?;
        let known = floor.keys.iter().find(|key| key.fingerprint == fingerprint)?;
        known.policy.to_policy(&known.name).ok()
    }

    fn take_as_approved(
        &self,
        mut inner: MutexGuard<'_, Inner>,
        config: &Config,
        mut approved: Approved,
    ) {
        if let Some(before) = &inner.floor {
            approved.keep_missing(before, floor_is_the_users(&inner), config);
        }
        inner.floor = Some(approved);
        inner.held_back = false;
        let written = self.write(&inner);
        inner.unwritten = !written;
        // Not written, a baseline that waits for its unlock keeps waiting: that unlock
        // still checks its MAC before writing over it.
        if !written && matches!(inner.standing, Standing::Waiting { .. }) {
            return;
        }
        inner.stored = None;
        inner.standing = match (&inner.standing, written) {
            (Standing::Verified | Standing::Refused(_), true) => Standing::Verified,
            (_, true) => Standing::Recorded,
            (Standing::NothingToVerifyWith, false) => Standing::NothingToVerifyWith,
            (Standing::NoKeyForBaseline, false) => Standing::NoKeyForBaseline,
            (_, false) => Standing::Unrecorded,
        };
    }

    /// Signs the floor with the key that signs and writes it, with only the vaults whose
    /// source is trusted: the others read as added at the next start. False when there is
    /// no key or the write failed.
    fn write(&self, inner: &Inner) -> bool {
        let Some(approved) = &inner.floor else { return false };
        let approved = &approved.only_vaults_where(|name, vault| {
            trusts(inner, name, vault.source.as_deref(), vault.sealed_label.as_deref())
        });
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
    /// once, or the next start would find it sealed by a key that opens nothing. That holds
    /// only for an account the baseline names or the user approved (see
    /// [`account_may_reseal`]): the id is the server's, so another account of it, as after
    /// an email change in the file, derives a key under the same id. That key is dropped:
    /// it neither seals nor signs anything, and the baseline stays as it is until a dialog
    /// approves the account, after which the next offer of the key seals it again.
    pub(crate) fn offer(&self, key: MacKey) -> Offer {
        let mut inner = self.inner();
        let id = key.id.clone();
        let rekeyed = inner.keys.get(&id).is_some_and(|held| held.bytes != key.bytes);
        // A file the user declined says nothing against the baseline it was held to.
        let trusted_now = !inner.unwritten
            && matches!(
                inner.standing,
                Standing::Verified | Standing::Recorded | Standing::Refused(_)
            );
        // The same account anew under a new master key needs no name to be known: it is the
        // key it replaces, from the same account. Anything else must be an account the
        // baseline names or the user approved.
        let same_account = rekeyed
            && key.account.as_deref().is_some_and(names_an_account)
            && inner.keys.get(&id).is_some_and(|held| {
                held.account.as_deref().map(normalised_identity)
                    == key.account.as_deref().map(normalised_identity)
            });
        // Whatever the standing: a key kept here would sign the next write.
        if rekeyed && !same_account && !account_may_reseal(&inner, &id, key.account.as_deref()) {
            return Offer::Nothing;
        }
        inner.keys.insert(id.clone(), key);
        if rekeyed && trusted_now {
            let written = self.write(&inner);
            inner.unwritten = !written;
            return if written { Offer::Recorded } else { Offer::Nothing };
        }
        let waits_for_this =
            matches!(&inner.standing, Standing::Waiting { key_id, .. } if *key_id == id);
        if !waits_for_this {
            if !inner.unwritten {
                return Offer::Nothing;
            }
            let written = self.write(&inner);
            inner.unwritten = !written;
            if !written {
                return Offer::Nothing;
            }
            inner.stored = None;
            inner.standing = match inner.standing {
                Standing::Verified | Standing::Refused(_) => Standing::Verified,
                _ => Standing::Recorded,
            };
            return Offer::Recorded;
        }
        let (Some(stored), Some(key)) = (&inner.stored, inner.keys.get(&id)) else {
            return Offer::Nothing;
        };
        let matches = mac_of(key, &stored.mac_key, &stored.approved)
            .is_ok_and(|mac| mac.verify_slice(&stored.mac).is_ok());
        if matches {
            let sealed = stored.approved.sealed_by(&stored.mac_key);
            let verifier = key.duplicate();
            inner.verified = sealed.settings().ok();
            inner.verified_by = inner.verified.is_some().then_some(verifier);
            if !inner.unwritten {
                inner.approved_prompter = sealed.agent.prompter.clone();
            }
            inner.stored = None;
            inner.standing = Standing::Verified;
            // What a reload approved while the baseline waited, and the sources a warning
            // approved, now that it is checked.
            if inner.unwritten || inner.sources_unwritten {
                let written = self.write(&inner);
                inner.unwritten = inner.unwritten && !written;
                inner.sources_unwritten = !written;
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
        let bundled =
            self.started_prompter.is_some() && inner.approved_prompter != self.started_prompter;
        // Sentences that depend on the dialog say which one is in use until then.
        let with_dialog = |sentence: Explanation| {
            if bundled {
                Explanation::BundledDialogUntilThen { sentence: Box::new(sentence) }
            } else {
                sentence
            }
        };
        // The same where no unlock to come makes the file's own program the dialog.
        let with_bundled = |sentence: Explanation| {
            if bundled {
                Explanation::BundledDialogInUse { sentence: Box::new(sentence) }
            } else {
                sentence
            }
        };
        let (verified, why, wrong) = match &inner.standing {
            Standing::NoBaseline => (false, with_bundled(Explanation::BaselineMissing), false),
            Standing::NothingToVerifyWith => {
                (false, with_bundled(Explanation::BaselineNothingToVerifyWith), false)
            }
            Standing::NoKeyForBaseline => {
                (false, with_dialog(Explanation::BaselineWithoutKey), true)
            }
            Standing::Unusable(why) => {
                (false, Explanation::BaselineUnusable { why: why.clone() }, true)
            }
            Standing::Waiting { key_id, what }
                if inner.expected_keys.as_ref().is_some_and(|keys| !keys.contains(key_id)) =>
            {
                let sentence = Explanation::BaselineNeverChecked {
                    what: Box::new(what.clone()),
                    key_id: key_id.clone(),
                };
                (false, with_dialog(sentence), true)
            }
            Standing::Waiting { what, .. } => {
                let sentence = Explanation::BaselineWaiting { what: Box::new(what.clone()) };
                (false, with_dialog(sentence), false)
            }
            Standing::Tampered { key_id } => {
                let sentence = Explanation::BaselineTampered { key_id: key_id.clone() };
                (false, with_dialog(sentence), true)
            }
            // The MAC binds no generation, so "the last baseline this device kept" is as much
            // as it can say: see the module docs on replay.
            Standing::Verified => (true, with_dialog(Explanation::BaselineVerified), false),
            Standing::Recorded => (false, with_bundled(Explanation::BaselineRecorded), false),
            Standing::Unrecorded => (false, with_bundled(Explanation::BaselineUnrecorded), false),
            Standing::Refused(summary) => {
                let sentence = Explanation::BaselineRefused { summary: summary.clone() };
                (true, with_dialog(sentence), true)
            }
        };
        let detail = why.english();
        let problem = wrong.then(|| KeyProblem {
            kind: ProblemKind::Configuration,
            name: "configuration".to_owned(),
            message: detail.clone(),
            explanation: Some(why.clone()),
        });
        Report { verified, detail, explanation: why, problem }
    }
}

#[cfg(test)]
mod tests;
