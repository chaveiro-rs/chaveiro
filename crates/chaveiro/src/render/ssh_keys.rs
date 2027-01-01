// SPDX-License-Identifier: GPL-3.0-or-later

//! SSH keys: the list, and what making, unlocking and removing one answers.

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{
    DaemonStatus, Problem, ProblemKind, SshEnclaveAccess, SshKey, SshKeyCertificate,
    SshKeyCertificateState, SshKeyState, VaultSshKeyCreated, VaultState, VaultStatus,
    utc_time_words,
};

use super::{Style, Tone, header_row, in_vault, short_item_id, table};
use crate::duration::human_duration;
use crate::offers::VaultOffers;

/// `chaveiro ssh new` and `ssh import`: what was saved, then the public key alone on the
/// last line, ready for an authorized_keys file.
#[must_use]
pub fn ssh_key_created(answer: &VaultSshKeyCreated, chosen: Option<&str>) -> String {
    let short_id = short_item_id(&answer.item_id);
    let VaultSshKeyCreated { item, algorithm, fingerprint, .. } = answer;
    let mut text = tr!(
        "Saved the new {algorithm} key {item} ({short_id}), {fingerprint}.\n",
        algorithm = algorithm,
        item = without_disguises(item),
        short_id = short_id,
        fingerprint = fingerprint
    );
    match (&answer.sync_problem, answer.served) {
        (_, true) => text.push_str(tr!("The agent serves it now. Its public key:\n")),
        // The agent serves what this device's copy holds, which lacks the key yet.
        (Some(problem), false) => text.push_str(&tr!(
            "The server has it, but this device does not show it yet: {problem}. \
             `{sync_command}` brings it, and the agent serves it then. Its public key:\n",
            problem = without_disguises(problem),
            sync_command = in_vault("chaveiro vault sync", chosen)
        )),
        (None, false) => {
            // The agent's own reason, or this program's pointer to where it is told.
            let why =
                answer.not_served.as_deref().unwrap_or_else(|| tr!("`chaveiro status` says why"));
            let why = without_disguises(why);
            text.push_str(&tr!("The agent does not serve it: {why}. Its public key:\n", why = why));
        }
    }
    // The comment at its end is the item's name.
    text.push_str(&without_disguises(&answer.public_key));
    text.push('\n');
    text
}

/// `chaveiro ssh new --source tpm`: what was made, then the public key alone on the last
/// line, ready for an authorized_keys file.
#[must_use]
pub fn tpm_key_created(key: &SshKey, pin: bool) -> String {
    let mut text = tr!(
        "Made the {algorithm} key {name} in the TPM, {fingerprint}. It cannot leave the TPM.\n",
        algorithm = key.algorithm,
        name = key.name,
        fingerprint = key.fingerprint
    );
    if pin {
        text.push_str(tr!("Each signature asks for its PIN in the chaveiro dialog.\n"));
    }
    text + tr!("The agent serves it now. Its public key:\n") + &key.public_key + "\n"
}

/// `chaveiro ssh new --source secure-enclave`: what was made and what each signature asks,
/// then the public key alone on the last line.
#[must_use]
pub fn enclave_key_created(key: &SshKey, access: SshEnclaveAccess) -> String {
    let mut text = tr!(
        "Made the {algorithm} key {name} in the Secure Enclave, {fingerprint}. It cannot leave the chip.\n",
        algorithm = key.algorithm,
        name = key.name,
        fingerprint = key.fingerprint
    );
    text.push_str(match access {
        SshEnclaveAccess::Presence => {
            tr!("Each signature asks for Touch ID or the login password.\n")
        }
        SshEnclaveAccess::Biometry => tr!(
            "Each signature asks for Touch ID only, and enrolling another finger makes the key unusable.\n"
        ),
    });
    text + tr!("The agent serves it now. Its public key:\n") + &key.public_key + "\n"
}

/// `chaveiro ssh add`: what was written, and the key as it is served.
#[must_use]
pub fn file_key_added(config_file: &str, entry: &str, key: &SshKey) -> String {
    let added = tr!("Added to {file}:\n\n{entry}", file = config_file, entry = entry);
    let served = tr!(
        "The agent serves {name}, {fingerprint}.",
        name = key.name,
        fingerprint = key.fingerprint
    );
    format!("{added}\n{served}\n")
}

/// `chaveiro ssh add` with no agent running: what was written. The caller says how to
/// start the agent.
#[must_use]
pub fn file_key_written(config_file: &str, entry: &str) -> String {
    let added = tr!("Added to {file}:\n\n{entry}", file = config_file, entry = entry);
    format!("{added}\n{}\n", tr!("The agent serves it once it starts."))
}

/// `chaveiro ssh rm` for a key file.
#[must_use]
pub fn file_key_removed(name: &str, path: &str) -> String {
    tr!(
        "Removed the entry {name} from the configuration. The key file {path} stays.\n",
        name = name,
        path = path
    )
}

/// `chaveiro ssh rm` for a Secure Enclave key: the entry, and with it the key, is gone.
#[must_use]
pub fn enclave_key_deleted(name: &str, fingerprint: &str) -> String {
    tr!(
        "Removed the Secure Enclave key {name}, {fingerprint}. The wrapped key was in its entry, \
         so it cannot be made again, and a server that lists its public key no longer lets it in.\n",
        name = name,
        fingerprint = fingerprint
    )
}

/// `chaveiro ssh rm`.
#[must_use]
pub fn tpm_key_deleted(name: &str, fingerprint: &str) -> String {
    tr!(
        "Deleted the TPM key {name}, {fingerprint}. A server that lists its public key no \
         longer lets it in.\n",
        name = name,
        fingerprint = fingerprint
    )
}

/// `chaveiro ssh rm` when the TPM's key under the entry's name was not the one the entry
/// listed: only the entry went.
#[must_use]
pub fn tpm_key_entry_removed(name: &str, fingerprint: &str, kept_key_name: &str) -> String {
    tr!(
        "Removed the entry {name}, {fingerprint}. The TPM holds another key under the name \
         {kept}, so it was left in the TPM.\n",
        name = name,
        fingerprint = fingerprint,
        kept = kept_key_name
    )
}

/// `chaveiro ssh keys`.
#[must_use]
pub fn keys_table(style: Style, keys: &[SshKey]) -> String {
    if keys.is_empty() {
        return no_keys_served(&NoKeys::NothingConfigured);
    }
    // The column exists only when some key has a certificate, so a setup without any reads as
    // it always did.
    let with_certificates = keys.iter().any(|key| key.certificate.is_some());
    let with_sessions = keys.iter().any(|key| key.policy.sign_session != "off");
    let mut header = vec![
        tr!("column title" => "NAME"),
        tr!("column title" => "TYPE"),
        tr!("column title" => "STATE"),
        tr!("column title" => "GATE"),
        tr!("column title" => "RETAIN"),
        tr!("column title" => "ORIGINS"),
    ];
    if with_sessions {
        header.push(tr!("column title" => "SIGN SESSION"));
    }
    if with_certificates {
        header.push(tr!("column title" => "CERTIFICATE"));
    }
    let mut rows = vec![header_row(&header)];
    for key in keys {
        let (state, tone) = match key.state {
            // Nothing locks a key file without a passphrase: the agent just has not read it.
            SshKeyState::Locked if key.passphrase == Some(false) => {
                (tr!("no passphrase").to_owned(), Tone::Dim)
            }
            SshKeyState::Locked => (tr!("key state" => "locked").to_owned(), Tone::Dim),
            SshKeyState::Unlocked { remaining_seconds: Some(seconds) } => {
                (tr!("unlocked {time}", time = human_duration(seconds)), Tone::Good)
            }
            SshKeyState::Unlocked { remaining_seconds: None } => {
                (tr!("key state" => "unlocked").to_owned(), Tone::Good)
            }
            // Nothing to unlock: the device signs, after its own touch or PIN.
            SshKeyState::OnDevice => (tr!("key state" => "on device").to_owned(), Tone::Good),
            SshKeyState::Other => (tr!("key state" => "unknown").to_owned(), Tone::Dim),
        };
        let mut row = vec![
            (key.name.clone(), Some(Tone::Strong)),
            (key.algorithm.clone(), None),
            (state, Some(tone)),
            (key.policy.gate.clone(), None),
            (key.policy.retain.clone(), None),
            (key.policy.origins.join(", "), None),
        ];
        if with_sessions {
            row.push((key.policy.sign_session.clone(), None));
        }
        if with_certificates {
            row.push(certificate_cell(key.certificate.as_ref()));
        }
        rows.push(row);
    }
    table(style, &rows)
}

/// What the CERTIFICATE column says of a key: who it is for and until when, or why the
/// daemon does not offer it. A dash for a key without one.
fn certificate_cell(certificate: Option<&SshKeyCertificate>) -> (String, Option<Tone>) {
    let Some(certificate) = certificate else {
        return ("-".to_owned(), Some(Tone::Dim));
    };
    let Some(details) = &certificate.details else {
        return (tr!("certificate" => "unusable").to_owned(), Some(Tone::Warning));
    };
    let who = if details.principals.is_empty() {
        tr!("any user").to_owned()
    } else {
        details.principals.join(",")
    };
    let end = |until: Option<u64>| until.map_or_else(|| tr!("no end").to_owned(), utc_time_words);
    match certificate.state {
        SshKeyCertificateState::Offered => {
            (tr!("{who} until {end}", who = who, end = end(details.valid_before)), Some(Tone::Good))
        }
        SshKeyCertificateState::Expired => (
            tr!("{who} expired {end}", who = who, end = end(details.valid_before)),
            Some(Tone::Warning),
        ),
        SshKeyCertificateState::NotYetValid => (
            tr!("{who} from {start}", who = who, start = utc_time_words(details.valid_after)),
            Some(Tone::Warning),
        ),
        // `Unusable`, and a state of a daemon newer than this client.
        _ => (tr!("certificate" => "unusable").to_owned(), Some(Tone::Warning)),
    }
}

/// Why `chaveiro ssh keys` has no key to list, as far as the agent says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoKeys {
    /// Nothing is configured: add a key.
    NothingConfigured,
    /// This many configured keys failed to load, which adding one more does not fix.
    Failed(usize),
    /// A vault is locked: its keys appear once it is unlocked. Its name when the agent has
    /// several, as in the next two.
    VaultLocked(Option<String>),
    /// Nobody is logged in to a vault.
    VaultLoggedOut(Option<String>),
    /// A vault is a file the agent cannot read: there is nobody to log in to.
    VaultUnavailable(Option<String>),
}

/// Subjects that an agent older than [`Problem::kind`] gives to problems that are not about
/// a key: the daemon's protection, and what a reload cannot change in a running daemon.
const SUBJECTS_OF_AN_OLDER_AGENT_NOT_ABOUT_A_KEY: [&str; 3] =
    ["hardening", "agent.prompter", "vault.server"];

/// Whether `problem` is why a configured key is not served: the key failed to load, or the
/// vault that holds it did not open. Notices about the agent's protection or about a
/// setting a reload could not apply are not.
///
/// An agent that sets a kind is believed whatever the subject says: a key can be named
/// `hardening`. One that does not is judged by its subject, the one guess left, so a key
/// with such a name that failed to load goes uncounted for an agent that old.
fn is_a_key_that_failed(problem: &Problem) -> bool {
    match problem.kind {
        Some(ProblemKind::Key | ProblemKind::Vault) => true,
        Some(_) => false,
        None => !SUBJECTS_OF_AN_OLDER_AGENT_NOT_ABOUT_A_KEY.contains(&problem.subject.as_str()),
    }
}

/// How many of `problems` are configured keys that did not load.
fn failed_keys(problems: &[Problem]) -> usize {
    problems.iter().filter(|problem| is_a_key_that_failed(problem)).count()
}

impl NoKeys {
    /// Why the daemon that reports `status` serves no key: keys of the configuration that
    /// failed to load, a vault that has to be unlocked or logged in to before its keys
    /// appear, or nothing configured.
    #[must_use]
    pub fn of(status: &DaemonStatus) -> Self {
        let failed = failed_keys(&status.problems);
        if failed > 0 {
            return Self::Failed(failed);
        }
        let several = status.vaults.len() > 1;
        let rows = status.vaults.iter().map(|row| (Some(&row.name), &row.status));
        // An agent older than the rows has only the one.
        let only = status.vault.iter().filter(|_| status.vaults.is_empty());
        let vaults: Vec<_> = rows.chain(only.map(|vault| (None, vault))).collect();
        let first = |wanted: &dyn Fn(&VaultStatus) -> bool| {
            let (name, _) = vaults.iter().find(|(_, vault)| wanted(vault))?;
            Some(name.filter(|_| several).cloned())
        };
        if let Some(name) = first(&|vault| vault.state == VaultState::Locked) {
            Self::VaultLocked(name)
        } else if let Some(name) = first(&|vault| VaultOffers::of(vault).unavailable()) {
            Self::VaultUnavailable(name)
        } else if let Some(name) = first(&|vault| vault.state == VaultState::LoggedOut) {
            Self::VaultLoggedOut(name)
        } else {
            Self::NothingConfigured
        }
    }
}

/// The next step when nothing is configured, said by `ssh keys` and by `status`.
pub(super) fn add_a_key_words() -> &'static str {
    tr!("No SSH keys are served. Add a key file with `chaveiro ssh add <file>`.")
}

/// `chaveiro ssh keys` when no key is served.
#[must_use]
pub fn no_keys_served(why: &NoKeys) -> String {
    match why {
        NoKeys::NothingConfigured => {
            format!("{} {}\n", add_a_key_words(), tr!("`chaveiro status` shows where the file is."))
        }
        NoKeys::Failed(problems) => trn!(
            "No SSH keys are served: the agent reported {count} problem loading the \
             configured keys. `chaveiro status` shows it.\n",
            "No SSH keys are served: the agent reported {count} problems loading the \
             configured keys. `chaveiro status` shows them.\n",
            *problems as u64,
            count = problems
        ),
        NoKeys::VaultLocked(vault) => tr!(
            "No SSH keys are served yet: the vault is locked, and its keys appear once it is \
             unlocked. Run `{command}`.\n",
            command = in_vault("chaveiro vault unlock", vault.as_deref())
        ),
        NoKeys::VaultLoggedOut(vault) => tr!(
            "No SSH keys are served yet: nobody is logged in to the vault, and its keys appear \
             after a login. Run `{command}`.\n",
            command = in_vault("chaveiro vault login", vault.as_deref())
        ),
        NoKeys::VaultUnavailable(vault) => tr!(
            "No SSH keys are served yet: the vault is unavailable, and its keys appear once the \
             agent can read it. `{command}` says why.\n",
            command = in_vault("chaveiro vault", vault.as_deref())
        ),
    }
}

/// `chaveiro ssh keys --public`: one `authorized_keys` line per key.
#[must_use]
pub fn public_keys(keys: &[SshKey]) -> String {
    keys.iter().map(|key| without_disguises(&key.public_key) + "\n").collect()
}

/// `chaveiro ssh lock`.
#[must_use]
pub fn locked(key: Option<&str>, locked: u32) -> String {
    match (key, locked) {
        (Some(key), 0) => tr!("{key} was already locked.\n", key = key),
        (Some(key), _) => tr!("Locked {key}.\n", key = key),
        (None, 0) => tr!("No key was unlocked.\n").to_owned(),
        (None, locked) => trn!(
            "Locked {count} key.\n",
            "Locked {count} keys.\n",
            u64::from(locked),
            count = locked
        ),
    }
}

/// `chaveiro ssh unlock`.
#[must_use]
pub fn ssh_unlocked(key: &str, already: bool, remaining_seconds: Option<u64>) -> String {
    let key = without_disguises(key);
    match (already, remaining_seconds) {
        (true, Some(seconds)) => tr!(
            "{key} was already unlocked, for {time} more.\n",
            key = key,
            time = human_duration(seconds)
        ),
        (true, None) => tr!("{key} was already unlocked, until it is locked.\n", key = key),
        (false, Some(0)) => tr!(
            "The passphrase of {key} was right, but the dialog chose to keep it for no time: \
             it is locked again.\n",
            key = key
        ),
        (false, Some(seconds)) => {
            tr!("Unlocked {key} for {time}.\n", key = key, time = human_duration(seconds))
        }
        (false, None) => tr!("Unlocked {key} until it is locked.\n", key = key),
    }
}

#[cfg(test)]
mod tests;
