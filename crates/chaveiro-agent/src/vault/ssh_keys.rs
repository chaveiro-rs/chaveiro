// SPDX-License-Identifier: GPL-3.0-or-later

//! The SSH keys of the vault's items, served beside the key files: which items are served,
//! under which policy, and how the agent reaches a private key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

use chaveiro_core::audit::AuditEvent;
use chaveiro_core::config::{Config, KeySource as ConfiguredSource, VaultKeySelector};
use chaveiro_core::engine::Protection;
use chaveiro_core::policy::{KeyPolicy, OriginRule, PolicyOverride};
use chaveiro_core::secret::SecretBytes;
use chaveiro_prompt_proto as proto;
use chaveiro_ssh::agent::KeyEntry;
use chaveiro_ssh::certificate::{CertificateReading, CertificateSource};
use chaveiro_ssh::key::{
    KeyBacking, KeySource, PublicKeyInfo, QuickUnlockOffer, QuickUnlockRefusal, StartedQuickUnlock,
    UnlockError, private_key_from_openssh_text,
};

use super::{
    PendingQuickUnlock, QuickUnlockKeyProvider, VaultError, VaultKeyQuickUnlock, VaultService,
    VaultSshKey, VaultState, commands, quick_unlock,
};
use crate::keys::{KeyProblem, LoadedKeys};

impl VaultService {
    /// The SSH key items, less the ones moved to the trash since the latest sync, in the
    /// order their keys are served in: a key that several hold is served from the first.
    #[must_use]
    pub fn ssh_keys(&self) -> Vec<VaultSshKey> {
        let mut keys = self.account().ssh_keys();
        let trashed = self.trashed();
        keys.retain(|key| !trashed.contains(&key.id));
        // The server lists items in an order of its own, which changes from one sync to the
        // next. `ssh` offers keys in the order it gets them and servers count each offer, so
        // the order has to be one the user can predict: by name, then by id.
        keys.sort_by_cached_key(|item| (item.name.to_lowercase(), item.id.clone()));
        keys
    }

    /// The item each public key is served from, by fingerprint, with the policy that all the
    /// items holding the key ask for together.
    pub(crate) fn serving_items(&self) -> BTreeMap<String, VaultSshKey> {
        let mut serving: BTreeMap<String, VaultSshKey> = BTreeMap::new();
        for item in self.ssh_keys() {
            let Some(fingerprint) = fingerprint_of(&item) else { continue };
            if let Some(first) = serving.get_mut(&fingerprint) {
                let carried = first.policy.take();
                first.policy =
                    carried.map(|carried| carried_by_all(carried, item.policy.into_iter()));
            } else {
                serving.insert(fingerprint, item);
            }
        }
        serving
    }

    /// Whether one of its SSH key items has the public key with `fingerprint`
    /// (`SHA256:...`): what tells which vault a served vault key comes from.
    #[must_use]
    pub fn holds_public_key(&self, fingerprint: &str) -> bool {
        self.ssh_keys()
            .iter()
            .any(|item| fingerprint_of(item).is_some_and(|held| held == fingerprint))
    }

    /// The fingerprints [`VaultService::holds_public_key`] answers to, for a caller that
    /// has several keys to look for.
    pub(crate) fn public_key_fingerprints(&self) -> BTreeSet<String> {
        self.ssh_keys().iter().filter_map(fingerprint_of).collect()
    }

    /// Why each SSH key item listed without a public key has none, when the source says;
    /// see [`VaultAccount::ssh_key_problems`](super::VaultAccount::ssh_key_problems).
    #[must_use]
    pub fn ssh_key_problems(&self) -> BTreeMap<String, String> {
        self.account().ssh_key_problems()
    }

    /// The certificate line of each SSH key item that has one, by item id: what the vault
    /// holds while unlocked, and what it held when it was last unlocked while it is locked.
    /// Nothing once logged out.
    #[must_use]
    pub fn ssh_key_certificates(&self) -> BTreeMap<String, String> {
        let account = self.account();
        let mut remembered = self.certificates.lock().unwrap_or_else(PoisonError::into_inner);
        match account.state() {
            VaultState::Unlocked { .. } => *remembered = account.ssh_key_certificates(),
            VaultState::LoggedOut { .. } => remembered.clear(),
            VaultState::Locked { .. } => {}
        }
        remembered.clone()
    }

    /// The policy the SSH key item `item_id` carries, made stricter by what the items
    /// `also_in`, which hold the same key, carry. `None` while the vault is locked, and for
    /// an item that is gone.
    fn carried_policy(&self, item_id: &str, also_in: &[String]) -> Option<KeyPolicy> {
        // One hold of the account for all: a lock in between would leave the others out.
        let account = self.account();
        let carried = account.ssh_key_policy(item_id)?;
        Some(carried_by_all(carried, also_in.iter().filter_map(|id| account.ssh_key_policy(id))))
    }

    /// The private key of `item_id`, ready to sign with, after checking it belongs to the
    /// public key that was listed.
    pub(super) fn private_key(
        &self,
        item_id: &str,
        listed_public_blob: &[u8],
    ) -> Result<SecretBytes, UnlockError> {
        let text = self.account().ssh_private_key(item_id);
        let text = self.sealer_checked(text).map_err(|error| match error {
            VaultError::WrongPassword => UnlockError::WrongSecret,
            VaultError::Unavailable(reason) => UnlockError::Unavailable(reason),
        })?;
        let text = std::str::from_utf8(text.expose()).map_err(|_| {
            UnlockError::Unavailable(
                "(stored private key): expected text | received: bytes that are not UTF-8"
                    .to_owned(),
            )
        })?;
        let key = private_key_from_openssh_text(text, listed_public_blob)?;
        self.mark_used();
        Ok(key)
    }
}

/// The fingerprint of `item`'s public key, when it has one that reads.
fn fingerprint_of(item: &VaultSshKey) -> Option<String> {
    let line = item.public_key.as_deref()?;
    PublicKeyInfo::from_openssh_line(line).ok().map(|public| public.fingerprint)
}

/// The policy `item` would be served with if it were in the key list: what it carries,
/// tightened by every entry of `config` that names it, as [`load_scoped_vault_keys`]
/// tightens a key an entry claims or names among others.
#[must_use]
pub(crate) fn served_policy(
    item: &VaultSshKey,
    config: &Config,
    scope: VaultScope<'_>,
) -> KeyPolicy {
    let tighten: Vec<PolicyOverride> = config
        .keys
        .iter()
        .filter(|key| scope.holds(&key.source))
        .filter_map(|key| match &key.source {
            ConfiguredSource::Vault { selector, tighten, .. } if selects(selector, item) => {
                Some(tighten.clone())
            }
            _ => None,
        })
        .collect();
    effective_policy(item.policy.clone(), &tighten)
}

/// The policy of a vault key: what the item carries, or the default of a vault key while
/// nothing vouches for the item (`None`), made stricter by the local entries.
fn effective_policy(carried: Option<KeyPolicy>, tighten: &[PolicyOverride]) -> KeyPolicy {
    tighten.iter().fold(carried.unwrap_or_else(KeyPolicy::vault_default), |policy, entry| {
        policy.tightened_by(entry)
    })
}

/// The policy of a key whose item carries `carried`, made stricter by what the `others`,
/// the policies of more items of the vault with the same key, ask for.
fn carried_by_all(carried: KeyPolicy, others: impl Iterator<Item = KeyPolicy>) -> KeyPolicy {
    others.fold(carried, |policy, other| policy.tightened_by(&other.into()))
}

/// The private key of one vault item.
#[derive(Debug)]
pub struct VaultKeySource {
    service: Arc<VaultService>,
    item_id: String,
    /// The other items of the vault that hold this key, by id.
    also_in: Vec<String>,
    public_blob: Vec<u8>,
    /// What the local entries naming an item with this key restrict, each in turn. None
    /// without an entry.
    tighten: Vec<PolicyOverride>,
    /// What the key's dialog needs to offer Windows Hello for a locked vault. `None`
    /// offers the master password alone.
    quick_unlock: Option<Arc<VaultKeyQuickUnlock>>,
    /// The vault's name for the key's dialog, beside several vaults.
    dialog_vault: Option<String>,
}

impl KeySource for VaultKeySource {
    fn protection(&self) -> Protection {
        Protection::MasterPassword
    }

    fn vault_name(&self) -> Option<String> {
        self.dialog_vault.clone()
    }

    /// The item's own policy, from the moment the vault is unlocked: the key was listed
    /// with the default one if the vault was locked then.
    fn policy_now(&self) -> Option<KeyPolicy> {
        self.service
            .carried_policy(&self.item_id, &self.also_in)
            .map(|carried| effective_policy(Some(carried), &self.tighten))
    }

    /// The `origins` the local entries for this item name, all of them: an origin one
    /// entry leaves out is not named. Without an entry, or with one that leaves `origins`
    /// to the item, none: a locked vault cannot say what the item allows.
    fn origins_named_locally(&self) -> Vec<OriginRule> {
        let mut named: Option<Vec<OriginRule>> = None;
        for entry in &self.tighten {
            let Some(origins) = &entry.origins else { return Vec::new() };
            named = Some(match named {
                None => origins.clone(),
                Some(so_far) => so_far.into_iter().filter(|rule| origins.contains(rule)).collect(),
            });
        }
        named.unwrap_or_default()
    }

    fn ready(&self) -> Option<SecretBytes> {
        if !self.is_ready() {
            return None;
        }
        // An item that changed since it was listed is not ready: the agent then asks for
        // the master password and reports the change instead of signing.
        self.service.private_key(&self.item_id, &self.public_blob).ok()
    }

    fn is_ready(&self) -> bool {
        self.service.state().is_unlocked()
    }

    fn unapproved_source(&self) -> Option<chaveiro_prompt_proto::UnapprovedVaultSource> {
        // Asked only by the dialog that unlocks the vault for a key.
        self.service.unapproved_source_for_unlock()
    }

    fn unlock(&self, secret: Option<&str>) -> Result<SecretBytes, UnlockError> {
        let password = secret.ok_or(UnlockError::SecretRequired)?;
        self.service.prove_password(password).map_err(|error| match error {
            VaultError::WrongPassword => UnlockError::WrongSecret,
            VaultError::Unavailable(reason) => UnlockError::Unavailable(reason),
        })?;
        self.service.private_key(&self.item_id, &self.public_blob)
    }

    /// Windows Hello beside the master password, for a locked vault whose quick unlock is
    /// on and can run here, by the same rules as `chaveiro vault unlock`.
    fn quick_unlock(&self, give_up: &dyn Fn() -> bool) -> QuickUnlockOffer<'_> {
        let Some(support) = &self.quick_unlock else { return QuickUnlockOffer::default() };
        // Named in the unlock record; read now, as the control channel's unlock does.
        let VaultState::Locked { email: account, .. } = self.service.state() else {
            return QuickUnlockOffer::default();
        };
        // The dialog of a signature has no way to ask for a PIN: it takes the master
        // password.
        if support.system.asks_pin() {
            return QuickUnlockOffer { check: None, notice: None };
        }
        let offered = quick_unlock::offer_quick_unlock(
            &self.service,
            &*support.system,
            &support.settings,
            &support.server,
            give_up,
        );
        QuickUnlockOffer {
            check: offered.check.map(|(mut check, pending)| {
                // A system the daemon asks itself (Touch ID) has the dialog show a button
                // and nothing else: the sheet is asked once the button is pressed.
                let daemon_credential = support.system.runs_in_daemon().then(|| {
                    check.mode = proto::QuickUnlockMode::UnlockInDaemon;
                    check.credential.clone()
                });
                let started: Box<dyn StartedQuickUnlock + '_> = Box::new(VaultKeyStartedUnlock {
                    source: self,
                    support,
                    account,
                    pending,
                    daemon_credential,
                });
                (check, started)
            }),
            notice: offered.notice,
        }
    }
}

/// The quick unlock of a [`VaultKeySource`]'s dialog, waiting for the check's answer.
/// Holds the quick unlock turn until finished or dropped.
struct VaultKeyStartedUnlock<'source> {
    source: &'source VaultKeySource,
    support: &'source VaultKeyQuickUnlock,
    /// The account the unlock record names.
    account: String,
    pending: PendingQuickUnlock<'source>,
    /// The credential the daemon asks the system for itself when the dialog's button is
    /// pressed (Touch ID); `None` when the dialog runs the check (Windows Hello).
    daemon_credential: Option<String>,
}

impl StartedQuickUnlock for VaultKeyStartedUnlock<'_> {
    /// Unlocks the vault with the check's signature, or with what the system gives the
    /// daemon when the answer is the press of a Touch ID button, records it as
    /// `vault-unlock` does (`approval: quick-unlock`), and reads the key. A lock that came
    /// while the check was open throws the answer away, and the vault stays locked.
    fn finish(
        self: Box<Self>,
        answer: &proto::QuickUnlockAnswer,
        record: AuditEvent,
    ) -> Result<SecretBytes, QuickUnlockRefusal> {
        let Self { source, support, account, pending, daemon_credential } = *self;
        let record = AuditEvent { subject: Some(account), vault: support.vault.clone(), ..record };
        // What an answer that does not fit the check is worth: nothing, said as a failure.
        let misfit = |reason: String| {
            quick_unlock::CheckAnswer::new(&proto::QuickUnlockAnswer::Failed { reason })
        };
        let provider: Box<dyn QuickUnlockKeyProvider + '_> = match (&daemon_credential, answer) {
            (Some(credential), proto::QuickUnlockAnswer::Pressed) => {
                match support.system.local_provider(credential) {
                    Some(provider) => provider,
                    None => Box::new(misfit(format!(
                        "(Touch ID): expected the system to ask the daemon | received: no provider for {credential}"
                    ))),
                }
            }
            (Some(_), other) => Box::new(misfit(format!(
                "(dialog answer): expected a press of the Touch ID button | received: {other:?}"
            ))),
            (None, answer) => Box::new(quick_unlock::CheckAnswer::new(answer)),
        };
        match commands::finish_quick_unlock(
            &*support.audit,
            record,
            pending,
            &*provider,
            support.settings.login_password,
        ) {
            Ok(_) => source
                .service
                .private_key(&source.item_id, &source.public_blob)
                .map_err(QuickUnlockRefusal::Key),
            Err(failure) => Err(QuickUnlockRefusal::Fallback(quick_unlock::fallback_line_for(
                support.system.mechanism(),
                &failure,
            ))),
        }
    }
}

/// Which `[keys.<name>]` entries with `source = "vault"` a vault serves, when the file
/// names several vaults.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultScope<'a> {
    /// The vault's name: an entry that names another vault is not its own. `None` takes
    /// the entries of every vault.
    pub name: Option<&'a str>,
    /// Whether an entry that names no vault is its own: the default vault's.
    pub takes_unnamed: bool,
}

impl VaultScope<'_> {
    /// Every vault entry of the file, for a daemon with one vault.
    pub const EVERY_ENTRY: Self = VaultScope { name: None, takes_unnamed: true };

    /// Whether the entry with `source` is one of this vault's.
    #[must_use]
    pub fn holds(&self, source: &ConfiguredSource) -> bool {
        match source {
            ConfiguredSource::Vault { vault: None, .. } => self.takes_unnamed,
            ConfiguredSource::Vault { vault: Some(named), .. } => {
                self.name.is_none_or(|name| name == named)
            }
            ConfiguredSource::File { .. }
            | ConfiguredSource::SecurityKey { .. }
            | ConfiguredSource::Tpm { .. }
            | ConfiguredSource::SecureEnclave { .. } => false,
        }
    }
}

/// The fingerprints of the SSH key items of `service` that an entry of `scope` selects.
/// Of several vaults that hold one key, the one whose entry selects it serves it.
#[must_use]
pub fn claimed_fingerprints(
    service: &VaultService,
    config: &Config,
    scope: VaultScope<'_>,
) -> BTreeSet<String> {
    let selectors: Vec<&VaultKeySelector> = config
        .keys
        .iter()
        .filter(|key| scope.holds(&key.source))
        .filter_map(|key| match &key.source {
            ConfiguredSource::Vault { selector, .. } => Some(selector),
            ConfiguredSource::File { .. }
            | ConfiguredSource::SecurityKey { .. }
            | ConfiguredSource::Tpm { .. }
            | ConfiguredSource::SecureEnclave { .. } => None,
        })
        .collect();
    service
        .ssh_keys()
        .iter()
        .filter(|item| selectors.iter().any(|selector| selects(selector, item)))
        .filter_map(fingerprint_of)
        .collect()
}

/// Turns the vault's SSH key items into keys the agent serves.
///
/// An item the configuration names (`source = "vault"`) is served under the entry's name,
/// with the item's policy tightened by the entry. Any other item is served under its own
/// name with its own policy. While the vault is locked nothing vouches for the items'
/// policies, so each key gets the default one (one click, local requests only), tightened
/// by its entry; the real policy applies from the unlock on.
///
/// `served` are the keys already taken from files: a vault key equal to one of them, or
/// to another item, is reported and left out, because `ssh` names a key by its public
/// half and could never reach the second one. Of two items of this vault, the one left out
/// still restricts the key, by the policy it carries and by the entries that name it.
///
/// With `quick_unlock`, a key's dialog offers Windows Hello while the vault is locked.
///
/// `scope` names the vault among several: the entries of another vault are left for it,
/// and so are the keys with a fingerprint in `left_to_others` that no entry of `scope`
/// selects: another vault holds them too, and its entry selects them. `dialog_vault` is
/// the vault's name for the keys' dialogs, beside several vaults.
#[must_use]
pub fn load_scoped_vault_keys(
    service: &Arc<VaultService>,
    config: &Config,
    scope: VaultScope<'_>,
    left_to_others: &BTreeSet<String>,
    served: &[KeyEntry],
    quick_unlock: Option<&Arc<VaultKeyQuickUnlock>>,
    dialog_vault: Option<&str>,
) -> LoadedKeys {
    let items = service.ssh_keys();
    let certificates = service.ssh_key_certificates();
    let key_problems = service.ssh_key_problems();
    let mut loaded = LoadedKeys::default();
    // Which entry of the configuration claims each item, by item id.
    let mut claimed: BTreeMap<String, &chaveiro_core::config::KeyConfig> = BTreeMap::new();
    // What every entry that names an item restricts, by item id. An entry that names several
    // items claims none of them, but its restrictions hold for each: an item that takes
    // another's name, say through `ssh new deploy`, must not free the key the entry meant
    // from them. So do those of a second entry for a claimed item.
    let mut restrictions: BTreeMap<&str, Vec<PolicyOverride>> = BTreeMap::new();

    for key in config.keys.iter().filter(|key| scope.holds(&key.source)) {
        let ConfiguredSource::Vault { selector, tighten, .. } = &key.source else { continue };
        let problem = |message: String| KeyProblem::key(key.name.clone(), message);
        let matches: Vec<&VaultSshKey> =
            items.iter().filter(|item| selects(selector, item)).collect();
        for item in &matches {
            restrictions.entry(&item.id).or_default().push(tighten.clone());
        }
        match matches.as_slice() {
            [] => loaded.problems.push(problem(format!(
                "(vault item): expected {} | received: {}",
                describe_selector(selector),
                if items.is_empty() {
                    "no SSH key in the vault, or no vault on this device"
                } else {
                    "no such SSH key in the vault"
                },
            ))),
            [item] => {
                if let Some(earlier) = claimed.get(&item.id) {
                    loaded.problems.push(problem(format!(
                        "(vault item \"{}\"): expected one entry per item | received: also named \
                         by \"{}\", whose name it keeps; the restrictions of both apply",
                        item.name, earlier.name
                    )));
                } else {
                    claimed.insert(item.id.clone(), key);
                }
            }
            several => {
                loaded.problems.push(problem(format!(
                    "(vault item): expected {} to name one SSH key | received: {} of them, each \
                     served under this entry's restrictions; use item_id or fingerprint",
                    describe_selector(selector),
                    several.len()
                )));
            }
        }
    }

    let fingerprints: Vec<Option<String>> = items.iter().map(fingerprint_of).collect();
    for item in &items {
        let entry = claimed.get(&item.id).copied();
        let name = entry.map_or_else(|| item.name.clone(), |entry| entry.name.clone());
        let problem = |message: String| KeyProblem::key(name.clone(), message);
        let public = match item.public_key.as_deref().map(PublicKeyInfo::from_openssh_line) {
            Some(Ok(public)) => public,
            Some(Err(error)) => {
                loaded.problems.push(problem(format!("(vault item \"{}\"): {error}", item.name)));
                continue;
            }
            None => {
                let reason = key_problems
                    .get(&item.id)
                    .map_or("expected a public key | received: none", String::as_str);
                loaded.problems.push(problem(format!("(vault item \"{}\"): {reason}", item.name)));
                continue;
            }
        };
        if entry.is_none()
            && !restrictions.contains_key(item.id.as_str())
            && left_to_others.contains(&public.fingerprint)
        {
            continue;
        }
        let same_key = |other: &&KeyEntry| other.public.blob == public.blob;
        // Within this vault the item left out still restricts the key, as below.
        let earlier = served.iter().find(same_key).map(|other| (other, "")).or_else(|| {
            let of_this_vault = loaded.entries.iter().find(same_key)?;
            Some((of_this_vault, ", which the restrictions of this item apply to as well"))
        });
        if let Some((earlier, restricted)) = earlier {
            let reported = problem(format!(
                "(vault item \"{}\"): expected a key no other entry uses | received: the key of \
                 \"{}\"{restricted}",
                item.name, earlier.name
            ));
            loaded.problems.push(reported);
            continue;
        }

        // Another item may hold the same key, and is left out below as a second one: what it
        // carries and what the entries that name it restrict hold for the key all the same.
        let others: Vec<&VaultSshKey> = items
            .iter()
            .zip(&fingerprints)
            .filter(|(other, held)| {
                other.id != item.id && held.as_ref() == Some(&public.fingerprint)
            })
            .map(|(other, _)| other)
            .collect();
        let tighten: Vec<PolicyOverride> = std::iter::once(item)
            .chain(others.iter().copied())
            .filter_map(|holder| restrictions.get(holder.id.as_str()))
            .flatten()
            .cloned()
            .collect();
        // All the items have a policy, or none while the vault is locked.
        let carried = item.policy.clone().map(|carried| {
            carried_by_all(carried, others.iter().filter_map(|other| other.policy.clone()))
        });
        let policy = effective_policy(carried, &tighten);
        let taken = |candidate: &str| {
            served.iter().chain(&loaded.entries).any(|other| other.name == candidate)
                || config.keys.iter().any(|key| key.name == candidate && entry.is_none())
        };
        let name = unique_name(&name, &item.id, taken);
        loaded.entries.push(KeyEntry {
            name,
            policy,
            kind: proto::KeySource::Vault,
            source: KeyBacking::PrivateKey(Box::new(VaultKeySource {
                service: Arc::clone(service),
                item_id: item.id.clone(),
                also_in: others.iter().map(|other| other.id.clone()).collect(),
                public_blob: public.blob.clone(),
                tighten,
                quick_unlock: quick_unlock.cloned(),
                dialog_vault: dialog_vault.map(str::to_owned),
            })),
            // Read once: every change of the vault rebuilds the keys, so a certificate
            // renewed in the item is picked up by the sync that brings it.
            certificate: certificates.get(&item.id).map(|line| {
                Box::new(CertificateReading::from_openssh_line(line, &public.blob))
                    as Box<dyn CertificateSource>
            }),
            public,
        });
    }
    loaded
}

/// Whether `selector` names `item`.
pub(crate) fn selects(selector: &VaultKeySelector, item: &VaultSshKey) -> bool {
    match selector {
        VaultKeySelector::ItemId(id) => item.id.eq_ignore_ascii_case(id),
        VaultKeySelector::Fingerprint(fingerprint) => item
            .public_key
            .as_deref()
            .and_then(|line| PublicKeyInfo::from_openssh_line(line).ok())
            .is_some_and(|public| public.fingerprint == *fingerprint),
        VaultKeySelector::ItemName(name) => item.name == *name,
    }
}

fn describe_selector(selector: &VaultKeySelector) -> String {
    match selector {
        VaultKeySelector::ItemId(id) => format!("an SSH key item with id {id}"),
        VaultKeySelector::Fingerprint(fingerprint) => {
            format!("an SSH key item with fingerprint {fingerprint}")
        }
        VaultKeySelector::ItemName(name) => format!("an SSH key item named \"{name}\""),
    }
}

/// `name`, or `name` with something added when `taken` says another key has it: the
/// command line and the audit log tell keys apart by name.
fn unique_name(name: &str, item_id: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_owned();
    }
    let marked = format!("{name} (vault)");
    if !taken(&marked) {
        return marked;
    }
    let short_id: String = item_id.chars().take(8).collect();
    format!("{name} (vault {short_id})")
}

#[cfg(test)]
mod tests;
