// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH key items: making one from a generated or an imported key, editing the policy it
//! carries, and restoring one from the trash.

use chaveiro_core::audit::WritePurpose;
use chaveiro_core::config::{Config, KeyConfig, KeySource as ConfiguredSource, VaultKeySelector};
use chaveiro_core::policy::KeyPolicy;
use chaveiro_core::policy_change::{PolicySetting as CorePolicySetting, policy_changes};
use chaveiro_core::synced_policy::policy_setting;
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, SecretText, SshKeyMaterial, VaultNewSshKey, VaultSshKeyChanges,
    VaultSshKeyCreated, VaultSshKeyPolicy,
};
use chaveiro_ssh::key::{PublicKeyInfo, UnlockError};
use chaveiro_ssh::new_key::{KeyFile, NewKey, NewKeyAlgorithm};
use chaveiro_vault::account::system_rng;
use chaveiro_vault::model::{
    CustomField, CustomValue, FieldKind, FieldSummary, SshKeyItem, ssh_key_policy,
};
use prompt::ItemPart;
use zeroize::Zeroizing;

use super::content::{field_name, secret};
use super::dialog::name_changed;
use super::{
    Recheck, Target, WriteRecords, approve, check_unlocked, folder_reason, named, write_approved,
};
use crate::control::Caller;
use crate::daemon::{DaemonState, OpenVault};
use crate::vault::commands::open_vault;
use crate::vault::items::Refusal;
use crate::vault::{ChosenFolder, EditableItem, PlannedWrite, VaultSshKey};

/// The dialog's lines for an edit of an SSH key item that holds `current`: each setting of
/// the policy it carries that changes, worded as `chaveiro ssh-set-policy` words it, then
/// the notes by name. Policy fields set to the value they read as already get one line by
/// name, so the dialog still says they are written.
pub(super) fn ssh_key_edit_changes(
    shown: &mut Vec<prompt::LoginChange>,
    changes: &VaultSshKeyChanges,
    current: Option<&EditableItem>,
) {
    let current = match current {
        Some(EditableItem::SshKey(item)) => Some(item),
        _ => None,
    };
    let touches_policy = !changes.policy.is_empty() || !changes.reset_policy.is_empty();
    let mut lines = Vec::new();
    if let Some(item) = current {
        let after = with_policy_changes(item.fields.clone(), changes);
        let (old, _) = ssh_key_policy(&policy_pairs(&item.fields));
        let (new, _) = ssh_key_policy(&policy_pairs(&after));
        lines = policy_changes(&old, &new)
            .into_iter()
            .map(|change| prompt::LoginChange::Policy {
                setting: change.setting.as_str().to_owned(),
                from: change.from,
                to: change.to,
                loosens: change.loosens,
            })
            .collect();
    }
    if touches_policy && lines.is_empty() {
        lines.push(named("policy", ItemPart::Policy));
    }
    shown.extend(lines);
    name_changed(shown, "notes", ItemPart::Notes, changes.notes.is_some());
}

/// The custom fields of an SSH key item as the policy reader takes them: (name, value) of
/// each that holds a value, a checkbox as `true` or `false`.
fn policy_pairs(fields: &[CustomField]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter_map(|field| {
            let value = match &field.value {
                CustomValue::Text(Some(value)) => value.clone(),
                CustomValue::Hidden(Some(value)) => value.as_str().to_owned(),
                CustomValue::Boolean(Some(value)) => value.to_string(),
                _ => return None,
            };
            Some((field_name(field).to_owned(), value))
        })
        .collect()
}

/// Whether `field` is a `chaveiro.*` field of policy `setting`, by the name the policy
/// reader matches: any case, spaces around it ignored.
fn is_policy_field(field: &CustomField, setting: &str) -> bool {
    !matches!(field.value, CustomValue::Linked(_))
        && policy_setting(field_name(field)).is_some_and(|name| name.eq_ignore_ascii_case(setting))
}

/// `fields` with the policy of `changes` written: a reset setting loses every field that
/// carries it; a set one takes the new value in the first field that carries it, keeping
/// that field's name and kind, and loses the others, so the item carries the value asked
/// for and no other; a setting no field carries gets a `chaveiro.<setting>` text field at
/// the end. Every other field stays as it was.
pub(super) fn with_policy_changes(
    mut fields: Vec<CustomField>,
    changes: &VaultSshKeyChanges,
) -> Vec<CustomField> {
    for setting in &changes.reset_policy {
        fields.retain(|field| !is_policy_field(field, setting));
    }
    for (setting, value) in changes.policy.settings() {
        let mut first = true;
        fields.retain_mut(|field| {
            if !is_policy_field(field, setting) {
                return true;
            }
            if !std::mem::take(&mut first) {
                return false;
            }
            field.value = match (&field.value, value.parse::<bool>()) {
                (CustomValue::Hidden(_), _) => {
                    CustomValue::Hidden(Some(Zeroizing::new(value.clone())))
                }
                (CustomValue::Boolean(_), Ok(flag)) => CustomValue::Boolean(Some(flag)),
                _ => CustomValue::Text(Some(value.clone())),
            };
            true
        });
        if first {
            fields.push(CustomField::text(format!("chaveiro.{setting}"), value));
        }
    }
    fields
}

/// Refuses an SSH key item edit whose policy would not read back as asked: a value the
/// reader warns about, a setting it does not know, one both set and reset, or a reset of a
/// setting the item `listed` does not carry.
pub(super) fn check_ssh_key_policy(
    name: &str,
    changes: &VaultSshKeyChanges,
    listed: &[FieldSummary],
) -> Result<(), Refusal> {
    let operation = format!("vault edit {name:?}");
    let (_, warnings) = ssh_key_policy(&policy_fields(&changes.policy));
    if let Some(warning) = warnings.first() {
        return Err(Refusal::new(
            "invalid-policy",
            format!("({operation}) {warning}; nothing was saved"),
        ));
    }
    let set: Vec<&str> = changes.policy.settings().into_iter().map(|(name, _)| name).collect();
    for asked in &changes.reset_policy {
        let settings = CorePolicySetting::ALL.map(CorePolicySetting::as_str);
        let Some(setting) = settings.into_iter().find(|known| known.eq_ignore_ascii_case(asked))
        else {
            return Err(Refusal::new(
                "invalid-policy",
                format!(
                    "({operation} policy reset): expected one of {} | received: {asked:?}",
                    settings.join(", ")
                ),
            ));
        };
        if set.contains(&setting) {
            return Err(Refusal::new(
                "invalid-policy",
                format!(
                    "({operation} policy {setting}): expected it set or reset | received: both"
                ),
            ));
        }
        let carried = listed.iter().any(|field| {
            field.kind != FieldKind::Linked
                && policy_setting(&field.name)
                    .is_some_and(|name| name.eq_ignore_ascii_case(setting))
        });
        if !carried {
            return Err(Refusal::new(
                "unknown-field",
                format!(
                    "({operation} policy reset): expected a setting the item carries | \
                     received: {setting}, which no chaveiro.{setting} field holds"
                ),
            ));
        }
    }
    Ok(())
}

/// Answers `vault-create-ssh-key`: saves a new SSH key item, generated here once the user
/// approves or imported from the request, with its policy in `chaveiro.*` fields, and
/// serves the key at once.
///
/// What can be refused without the user is refused before the dialog: a vault that is not
/// unlocked, an empty name, a policy setting that would not read back as given, an
/// algorithm this agent does not generate, an imported key it cannot read or does not sign
/// with, and a key the vault already holds. The audit records the fingerprint, never key
/// material.
pub(crate) fn create_ssh_key(
    state: &DaemonState,
    caller: &Caller<'_>,
    new: &VaultNewSshKey,
) -> Result<VaultSshKeyCreated, ControlError> {
    let operation = match new.material {
        SshKeyMaterial::Generate { .. } => "ssh new",
        SshKeyMaterial::Import { .. } | SshKeyMaterial::ImportFile { .. } => "ssh import",
    };
    let vault = open_vault(state, caller)?;
    let records = WriteRecords { state, caller };
    let refuse = |target: &Target, refusal: Refusal| records.refused(target, refusal);
    let mut target = Target {
        name: new.name.clone(),
        id: None,
        purpose: WritePurpose::CreateSshKey(None).to_string(),
        reprompt: false,
    };
    check_unlocked(vault).map_err(|refusal| refuse(&target, refusal))?;
    let fields = policy_fields(&new.policy);
    let (policy, prepared, name) =
        check_new_ssh_key(operation, new, &fields).map_err(|refusal| refuse(&target, refusal))?;
    target.name.clone_from(&name);
    check_name_free(operation, &name, vault, &state.config_in_effect())
        .map_err(|refusal| refuse(&target, refusal))?;
    if let Prepared::Imported(key) = &prepared {
        target.purpose = WritePurpose::CreateSshKey(Some(key.fingerprint())).to_string();
        check_key_new(operation, state, vault, key.public_key(), None)
            .map_err(|refusal| refuse(&target, refusal))?;
    }
    // Looked up before the dialog, so a folder the vault has no place for is refused before
    // the user is asked, and the dialog shows the folder as the vault names it.
    let folder =
        new_key_folder(vault, new.folder.as_deref()).map_err(|refusal| refuse(&target, refusal))?;
    let action = prompt::Action::SaveSshKey {
        algorithm: prepared.algorithm().to_owned(),
        fingerprint: match &prepared {
            Prepared::Imported(key) => Some(key.fingerprint().to_owned()),
            Prepared::Generate(_) => None,
        },
        policy: dialog_policy(&policy),
        folder: folder.as_ref().map(|chosen| chosen.name.clone()),
    };
    let approval = approve(state, vault, caller, operation, action, None, &target)?;

    // Made only now, so a denied request makes no key.
    let key = match prepared {
        Prepared::Imported(key) => key,
        Prepared::Generate(algorithm) => {
            NewKey::generate(algorithm, &mut system_rng()).map_err(|error| {
                let error = ControlError::new(ErrorCode::Failed, format!("({operation}): {error}"));
                records.failed(&target, approval, "internal", error)
            })?
        }
    };
    target.purpose = WritePurpose::CreateSshKey(Some(key.fingerprint())).to_string();
    // Checked again: a sync, a reload or another write may have come while the dialog was
    // open, bringing an item of that name or a key that is this one.
    let refuse_approved = |refusal: Refusal| records.refused_approved(&target, approval, refusal);
    check_name_free(operation, &name, vault, &state.config_in_effect()).map_err(refuse_approved)?;
    check_key_new(operation, state, vault, key.public_key(), None).map_err(refuse_approved)?;
    let (public_key, fingerprint) = (key.public_key().to_owned(), key.fingerprint().to_owned());
    let algorithm = key.algorithm().to_owned();
    // Wiped when dropped, once the write is sent.
    let item = SshKeyItem {
        name,
        private_key: key.into_private_key(),
        public_key: public_key.clone(),
        fingerprint: fingerprint.clone(),
        notes: new.notes.as_ref().and_then(secret),
        fields: fields.iter().map(|(name, value)| CustomField::text(name, value)).collect(),
        favorite: new.favorite,
        folder_id: folder.map(|chosen| chosen.id),
    };
    let written = write_approved(vault, &PlannedWrite::CreateSshKey(&item), Recheck::Skipped);
    drop(item);
    let written = records.settled(vault, operation, &target, approval, written)?;
    // The sync after the write brought the item: serve its key now.
    state.rebuild_keys();
    target.id = Some(written.item_id.clone());
    records.allowed(&target, approval);
    let not_served = why_not_served(state, &public_key, written.sync_problem.as_deref());
    Ok(VaultSshKeyCreated {
        item: target.name,
        item_id: written.item_id,
        public_key,
        fingerprint,
        algorithm,
        sync_problem: written.sync_problem,
        served: not_served.is_none(),
        not_served,
    })
}

/// The folder a new SSH key goes in, as the vault knows it: `None` for no folder (none
/// asked for, or an empty name).
///
/// # Errors
/// The vault's refusal of the folder (not found, ambiguous, not a usable group path),
/// before any dialog.
fn new_key_folder(vault: &OpenVault, asked: Option<&str>) -> Result<Option<ChosenFolder>, Refusal> {
    match asked.filter(|name| !name.is_empty()) {
        None => Ok(None),
        Some(name) => vault
            .service
            .folder(name)
            .map(Some)
            .map_err(|error| Refusal::new(folder_reason(&error), error.to_string())),
    }
}

/// Why the agent does not serve the new key `public_key`, by the key list as it stands;
/// `None` when it serves it from the vault.
fn why_not_served(
    state: &DaemonState,
    public_key: &str,
    sync_problem: Option<&str>,
) -> Option<String> {
    let blob = PublicKeyInfo::from_openssh_line(public_key).ok()?.blob;
    let statuses = state.agent.statuses();
    let served_from_vault =
        statuses.iter().any(|key| key.kind == prompt::KeySource::Vault && key.public.blob == blob);
    if served_from_vault {
        return None;
    }
    if let Some(problem) = sync_problem {
        return Some(format!("the sync after the write did not go through: {problem}"));
    }
    if let Some(other) = statuses.iter().find(|key| key.public.blob == blob) {
        return Some(format!(
            "it is the key of \"{}\", which the agent serves instead",
            other.name
        ));
    }
    Some("the agent left it out; `chaveiro status` says why".to_owned())
}

/// The key of a new SSH key item, before the dialog.
enum Prepared {
    /// To generate once the user approves.
    Generate(NewKeyAlgorithm),
    /// Read from the request.
    Imported(NewKey),
}

impl Prepared {
    /// The key type in words, as the key list shows it.
    fn algorithm(&self) -> &str {
        match self {
            Self::Generate(NewKeyAlgorithm::Ed25519) => "ED25519",
            Self::Imported(key) => key.algorithm(),
        }
    }
}

/// The `chaveiro.*` custom fields that carry `policy`, as (name, value).
fn policy_fields(policy: &VaultSshKeyPolicy) -> Vec<(String, String)> {
    policy
        .settings()
        .into_iter()
        .map(|(setting, value)| (format!("chaveiro.{setting}"), value))
        .collect()
}

/// Refuses a new SSH key no client should save: no name, a policy field that would not
/// read back as given, a key type this agent does not generate, an imported key it cannot
/// read or does not sign with, a key file whose passphrase is wrong or missing. Returns the
/// policy the item will carry, its key and its name.
fn check_new_ssh_key(
    operation: &str,
    new: &VaultNewSshKey,
    fields: &[(String, String)],
) -> Result<(KeyPolicy, Prepared, String), Refusal> {
    let unnamed = || {
        Refusal::new(
            "invalid-item",
            format!("({operation}): expected a name for the new key | received: an empty one"),
        )
    };
    let import_file = matches!(new.material, SshKeyMaterial::ImportFile { .. });
    // A key file sent whole may name itself, once it is read.
    if new.name.trim().is_empty() && !import_file {
        return Err(unnamed());
    }
    // Checked by the reader a sync uses: what it warns about would not say what was asked.
    let (policy, warnings) = ssh_key_policy(fields);
    if let Some(warning) = warnings.first() {
        return Err(Refusal::new(
            "invalid-policy",
            format!("({operation}) {warning}; nothing was saved"),
        ));
    }
    let prepared = match &new.material {
        SshKeyMaterial::Generate { algorithm } => {
            Prepared::Generate(algorithm.parse().map_err(|error| {
                Refusal::new("unsupported-algorithm", format!("({operation}) {error}"))
            })?)
        }
        SshKeyMaterial::Import { private_key } => Prepared::Imported(
            NewKey::from_openssh_text(private_key.expose())
                .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?,
        ),
        SshKeyMaterial::ImportFile { contents, passphrase, .. } => {
            Prepared::Imported(decrypt_key_file(operation, contents, passphrase.as_ref())?)
        }
    };
    let mut name = if new.name.trim().is_empty() { String::new() } else { new.name.clone() };
    if name.is_empty() {
        // The key's comment, else the file's name, as `chaveiro ssh import` names it.
        let comment = match &prepared {
            Prepared::Imported(key) => key.comment().trim().to_owned(),
            Prepared::Generate(_) => String::new(),
        };
        let file_name = match &new.material {
            SshKeyMaterial::ImportFile { file_name, .. } => file_name.clone(),
            _ => None,
        };
        name = Some(comment)
            .filter(|comment| !comment.is_empty())
            .or_else(|| file_name.map(|name| name.trim().to_owned()))
            .unwrap_or_default();
    }
    if name.is_empty() {
        return Err(unnamed());
    }
    Ok((policy, prepared, name))
}

/// The key in `contents`, a key file a client read, decrypted with `passphrase` when it
/// has one. Done before the dialog, so the dialog shows the key's fingerprint, and a wrong
/// or missing passphrase is answered with [`ErrorCode::WrongPassphrase`] and no dialog.
/// The decrypted key is wiped with the [`NewKey`]; the request's texts with the request.
fn decrypt_key_file(
    operation: &str,
    contents: &SecretText,
    passphrase: Option<&SecretText>,
) -> Result<NewKey, Refusal> {
    let invalid = |error: &dyn std::fmt::Display| {
        Refusal::new("invalid-key", format!("({operation}) {error}"))
    };
    let file =
        KeyFile::from_bytes(contents.expose().as_bytes()).map_err(|error| invalid(&error))?;
    let wrong = |received: &str| Refusal {
        reason: "wrong-passphrase",
        error: ControlError::new(
            ErrorCode::WrongPassphrase,
            format!(
                "({operation}): expected the passphrase of the key file | received: {received}; \
                 nothing was saved"
            ),
        ),
    };
    file.into_new_key(passphrase.map(SecretText::expose)).map_err(|error| match error {
        UnlockError::WrongSecret => wrong("one that does not decrypt it"),
        UnlockError::SecretRequired => wrong("none"),
        other => invalid(&other),
    })
}

/// The entry of `config` that names an item of `vault` with `item = "<name>"`. Matched as
/// [`crate::vault::load_scoped_vault_keys`] matches an entry: exactly, and only the entries
/// for `vault`, as an entry for another vault never looks here.
fn entry_naming<'a>(config: &'a Config, vault: &OpenVault, name: &str) -> Option<&'a KeyConfig> {
    config.keys.iter().filter(|key| key.source.is_held_by_vault(&vault.name)).find(|key| {
        matches!(&key.source, ConfiguredSource::Vault {
            selector: VaultKeySelector::ItemName(named), ..
        } if named == name)
    })
}

/// Refuses a name an SSH key item of `vault` has, or an entry of the configuration names
/// there ([`entry_naming`]). A second item of that name would make such an entry name two
/// items, and the key it means could no longer be told apart.
fn check_name_free(
    operation: &str,
    name: &str,
    vault: &OpenVault,
    config: &Config,
) -> Result<(), Refusal> {
    let choose = "; choose another name (for ssh import, with --name)";
    if let Some(existing) = vault.service.ssh_keys().iter().find(|key| key.name == name) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no SSH key item has | received: {name:?}, the \
                 name of item {} ({}){choose}",
                existing.name, existing.id
            ),
        ));
    }
    if let Some(entry) = entry_naming(config, vault, name) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no configured key names | received: {name:?}, \
                 which [keys.{}] names with item = {name:?}{choose}",
                entry.name
            ),
        ));
    }
    Ok(())
}

/// Refuses renaming an SSH key item of `vault` from `old` to `new` when an entry of the
/// configuration names either ([`entry_naming`]): away from it, the entry would name no item
/// and its tighter policy would no longer apply; to it, the entry would take an item it did
/// not mean.
pub(super) fn check_rename_keeps_entries(
    old: &str,
    new: &str,
    vault: &OpenVault,
    config: &Config,
) -> Result<(), Refusal> {
    if old == new {
        return Ok(());
    }
    if let Some(entry) = entry_naming(config, vault, old) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "(vault edit {old:?}): expected a rename of an item no configured key names | \
                 received: [keys.{}] names it with item = {old:?}; change that entry first, or \
                 name the item by id with item_id",
                entry.name
            ),
        ));
    }
    if let Some(entry) = entry_naming(config, vault, new) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "(vault edit {old:?}): expected a name no configured key names | received: \
                 {new:?}, which [keys.{}] names with item = {new:?}; choose another name",
                entry.name
            ),
        ));
    }
    Ok(())
}

/// Refuses the key of `public_key` when the vault or the agent holds it already, naming
/// who holds it: an SSH key item other than `except_id`, compared by its public key, or by
/// fingerprint when that does not parse, or a key the agent serves from a file.
fn check_key_new(
    operation: &str,
    state: &DaemonState,
    vault: &OpenVault,
    public_key: &str,
    except_id: Option<&str>,
) -> Result<(), Refusal> {
    let public = PublicKeyInfo::from_openssh_line(public_key)
        .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?;
    let items =
        vault.service.items().map_err(|error| Refusal::new("unavailable", error.to_string()))?;
    let duplicate = |holder: String, expected: &str| {
        Err(Refusal::new(
            "duplicate-key",
            format!(
                "({operation}): expected {expected} | received: {}, the key of {holder}",
                public.fingerprint
            ),
        ))
    };
    for held in vault.service.ssh_keys() {
        if except_id == Some(held.id.as_str()) {
            continue;
        }
        let same = match held.public_key.as_deref().map(PublicKeyInfo::from_openssh_line) {
            Some(Ok(other)) => other.blob == public.blob,
            // An item whose public key does not parse still says its fingerprint.
            _ => items.iter().any(|item| {
                item.id == held.id && item.fingerprint.as_deref() == Some(&public.fingerprint)
            }),
        };
        if same {
            return duplicate(format!("{:?}", held.name), "a key the vault does not hold");
        }
    }
    let from_file =
        state.agent.statuses().into_iter().find(|served| {
            served.kind == prompt::KeySource::File && served.public.blob == public.blob
        });
    if let Some(served) = from_file {
        return duplicate(
            format!("file key {:?}", served.name),
            "a key the agent does not serve already",
        );
    }
    Ok(())
}

/// The trashed SSH key item `id` as a restore would serve it again, refused when it has no
/// public key the agent reads: the dialog has to show which key comes back.
pub(super) fn restored_ssh_key(
    operation: &str,
    vault: &OpenVault,
    id: &str,
) -> Result<(VaultSshKey, PublicKeyInfo), Refusal> {
    let key = vault
        .service
        .trashed_ssh_key(id)
        .map_err(|error| Refusal::new("unavailable", error.to_string()))?
        .ok_or_else(|| {
            Refusal::new(
                "unknown-item",
                format!("({operation}): expected an SSH key item in the trash | received: {id}"),
            )
        })?;
    let public = key
        .public_key
        .as_deref()
        .map(PublicKeyInfo::from_openssh_line)
        .transpose()
        .map_err(|error| Refusal::new("invalid-key", format!("({operation}) {error}")))?
        .ok_or_else(|| {
            Refusal::new(
                "invalid-key",
                format!(
                    "({operation} {:?}): expected a public key to show | received: none",
                    key.name
                ),
            )
        })?;
    Ok((key, public))
}

/// Refuses to restore SSH key item `key` when it would come back beside a key the agent
/// serves: an SSH key item of the same name, which `item = "<name>"` entries could no
/// longer tell apart, or the same key held by another item or a key file, which `ssh`
/// could reach only once and whose entry's tightening the restored copy could slip past.
/// An entry that names the trashed item itself is no conflict: it tightens it once back.
pub(super) fn check_restored_key_free(
    operation: &str,
    state: &DaemonState,
    vault: &OpenVault,
    key: &VaultSshKey,
) -> Result<(), Refusal> {
    let live = vault.service.ssh_keys();
    if let Some(existing) = live.iter().find(|held| held.name == key.name && held.id != key.id) {
        return Err(Refusal::new(
            "name-taken",
            format!(
                "({operation}): expected a name no SSH key item has | received: {:?}, the name \
                 of item {}; rename or trash that item first",
                key.name, existing.id
            ),
        ));
    }
    let public_key = key.public_key.as_deref().unwrap_or_default();
    check_key_new(operation, state, vault, public_key, Some(&key.id))
}

/// What the dialog shows to restore SSH key item `key`: its type, fingerprint and the
/// policy it will be served with, as a new key's dialog shows them.
pub(super) fn restore_ssh_key_action(
    key: &VaultSshKey,
    public: &PublicKeyInfo,
    config: &Config,
    scope: crate::vault::VaultScope<'_>,
) -> prompt::Action {
    prompt::Action::RestoreSshKey {
        algorithm: public.algorithm.clone(),
        fingerprint: public.fingerprint.clone(),
        policy: dialog_policy(&crate::vault::served_policy(key, config, scope)),
    }
}

/// The policy the dialog shows: every setting of `policy`, the key's effective policy,
/// defaults included, each marked for caution when it asks for less or answers more places
/// than a vault key does by default, as a policy edit from that default would be judged.
fn dialog_policy(policy: &KeyPolicy) -> Vec<prompt::PolicySetting> {
    let looser = policy_changes(&KeyPolicy::vault_default(), policy);
    CorePolicySetting::ALL
        .into_iter()
        .map(|setting| prompt::PolicySetting {
            setting: setting.as_str().to_owned(),
            value: setting.value_in(policy),
            caution: looser.iter().any(|change| change.setting == setting && change.loosens),
        })
        .collect()
}

#[cfg(test)]
mod tests;
