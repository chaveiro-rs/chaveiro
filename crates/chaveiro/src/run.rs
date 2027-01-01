// SPDX-License-Identifier: GPL-3.0-or-later

//! Carrying out a command against the daemon.

use std::fmt;
use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaveiro_core::audit::AuditRecord;
use chaveiro_core::display_text::lines_without_disguises;
use chaveiro_core::secret::SecretBytes;
use chaveiro_core::timestamp::parse_rfc3339_utc;
use chaveiro_i18n::{tr, trn};
use chaveiro_passgen as generator;
use chaveiro_proto::{
    CallError, Client, ControlError, DaemonGaveUp, ErrorCode, InputPending, NO_LOGIN_REASON,
    NewVaultSource, PasswordRules, Request, Response, SecretText, SshKeyMaterial, SshKeyState,
    TerminalAnswer, TerminalAsk, VaultCard, VaultCardChanges, VaultCredential,
    VaultCredentialQuery, VaultCustomField, VaultFieldValue, VaultFolder, VaultIdentity,
    VaultIdentityChanges, VaultItem, VaultLogin, VaultMergePick, VaultNewItem, VaultNewSshKey,
    VaultQuickUnlock, VaultRunField, VaultState, capability, sso_login_command,
};
use chaveiro_ssh::key::{KeyError, UnlockError};
use chaveiro_ssh::new_key::{KeyFile, NewKey};
use serde::ser::{Serialize, SerializeMap, Serializer};
use zeroize::Zeroizing;

use crate::api_key_input::ApiKeyInput;
use crate::cli::{
    AskedSecret, Command, ItemChanges, ItemPlace, KeysFormat, NewItem, PasswordSource,
    QuickUnlockAction,
};
use crate::command_table::Route;
use crate::offers::VaultOffers;
use crate::render::{self, Style};
use crate::ssh_add;

/// Why a command produced nothing to print.
#[derive(Debug)]
pub enum Failure {
    /// The call failed, or the daemon refused the request.
    Call(CallError),
    /// A login met key derivation settings the daemon refuses unless told otherwise.
    KdfChanged {
        /// What the agent answered.
        refusal: ControlError,
        /// The command that accepts the settings.
        command: String,
    },
    /// A password login of an account that has to use single sign-on.
    SsoRequired {
        /// What the agent answered, with the server's words.
        refusal: ControlError,
        /// The command that logs the account in.
        command: String,
    },
    /// The daemon does not know the request: it is older than this program.
    OlderAgent(ControlError),
    /// The daemon answered with a response of another kind than the request's.
    UnexpectedAnswer {
        /// The request that was sent.
        request: &'static str,
    },
    /// The command is not one [`execute`] carries out: a local one, `vault login
    /// --api-key`, which [`login_with_api_key`] does, a write, which [`write_to_vault`]
    /// does, or `vault get --copy`, which [`fetch_field_to_copy`] does.
    NotForTheDaemon,
    /// `vault get` of a secret field with standard output on a terminal, without `--show`
    /// or `--copy`; nothing was sent.
    SecretOnTerminal {
        /// The field asked for, as typed.
        field: String,
    },
    /// The API key could not be read; the message names the half and why.
    ApiKeyInput(String),
    /// The password of a login to write could not be read or made; nothing was sent.
    PasswordInput(String),
    /// A write needs an unlocked vault, and a database file needs to be readable; the
    /// message says how to get one.
    VaultNotReady(String),
    /// The vault's source cannot do what the command asks (log in to a file, write to a
    /// source that takes no writes); nothing was typed or sent.
    NotForThisVault(String),
    /// The key file to import could not be read or decrypted; nothing was sent.
    KeyInput(String),
    /// Quick unlock was not turned on before anything was sent: Windows Hello cannot run
    /// here, or the user said no at the terminal.
    QuickUnlockNotAsked(String),
    /// A file named on the command line has no absolute path, such as an empty one;
    /// nothing was sent.
    FileName(String),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Call(error) => error.to_string(),
            // The refusal is the agent's sentence, in English; what follows is this program's.
            Self::KdfChanged { refusal, command } => tr!(
                "{refusal}\nNothing was sent to the server. If your account uses these settings \
                 because you set them in the web vault, run `{command}`; if you did not, the \
                 server may not be the one you think it is.",
                refusal = refusal,
                command = command
            ),
            Self::SsoRequired { refusal, command } => tr!(
                "{refusal}\nThis account signs in with single sign-on. Run `{command}`.",
                refusal = refusal,
                command = command
            ),
            Self::OlderAgent(refusal) => tr!(
                "{refusal}\nThe agent is older than this chaveiro. Restart it to use this \
                 command: `chaveiro stop`, then start `chaveiro-agent` again.",
                refusal = refusal
            ),
            Self::UnexpectedAnswer { request } => format!(
                "(control response): expected the answer to \"{request}\" | received: an answer of another kind"
            ),
            Self::NotForTheDaemon => {
                "(command): expected one the agent carries out | received: a local one".to_owned()
            }
            Self::SecretOnTerminal { field } => format!(
                "(vault get): expected --show to print {field:?} on this terminal, or --copy to \
                 put it on the clipboard | received: neither, with standard output on a \
                 terminal; piped or redirected it prints without them"
            ),
            Self::ApiKeyInput(message)
            | Self::PasswordInput(message)
            | Self::VaultNotReady(message)
            | Self::NotForThisVault(message)
            | Self::KeyInput(message)
            | Self::QuickUnlockNotAsked(message)
            | Self::FileName(message) => message.clone(),
        };
        // The agent's words may name an item or repeat a server's answer.
        f.write_str(&lines_without_disguises(&text))
    }
}

impl From<CallError> for Failure {
    fn from(error: CallError) -> Self {
        Self::Call(error)
    }
}

fn pretty_json<T: Serialize>(value: &T) -> String {
    serde_json::to_string_pretty(value).map_or_else(|_| String::new(), |json| json + "\n")
}

/// What a command prints of `value`: its JSON under `--json`, else what `text` renders.
fn printed<T: Serialize>(json: bool, value: &T, text: impl FnOnce(&T) -> String) -> String {
    if json { pretty_json(value) } else { text(value) }
}

/// What `chaveiro vault unlock` says while the agent's dialog is open: the dialog may be
/// behind other windows, and the command would look stuck.
#[must_use]
pub fn unlock_notice() -> &'static str {
    tr!("Type the master password in the chaveiro dialog.")
}

/// What `chaveiro vault login` says while the agent's dialogs are open.
#[must_use]
pub fn login_notice() -> &'static str {
    tr!("Type the master password in the chaveiro dialog. It asks for a code next if the account \
         needs one.")
}

/// What `chaveiro vault login --sso` says while the browser and the agent's dialogs are
/// open.
#[must_use]
pub fn sso_login_notice() -> &'static str {
    tr!("Sign in in the web browser the agent opens, then type the master password in the \
         chaveiro dialog.")
}

/// [`sso_login_notice`] for a master password typed at the terminal.
#[must_use]
pub fn sso_terminal_login_notice() -> &'static str {
    tr!("Sign in in the web browser the agent opens.")
}

/// What `chaveiro reload` says before it asks: the agent opens its dialog only when the
/// edit loosens something, and the command cannot know beforehand whether it does.
#[must_use]
pub fn reload_notice() -> &'static str {
    tr!("If the edit loosens a key or a setting, approve it in the chaveiro dialog.")
}

/// Whether [`reload_notice`] is worth printing for a reload of `config_file`: the file
/// reads and parses, so the agent gets as far as asking. For a file that does not, the
/// agent refuses at once and its error is all there is to read, so the notice would only
/// point at a dialog that never opens.
#[must_use]
pub fn reload_may_ask(config_file: &Path) -> bool {
    match std::fs::read_to_string(config_file) {
        Ok(text) => text.parse::<chaveiro_core::config::Config>().is_ok(),
        // No file is an empty configuration, which can loosen settings back to defaults.
        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
    }
}

/// Whether to print [`reload_notice`] before a reload, judged on the file the agent says
/// it reads: the one it was started with, which `--config` may have moved from the default.
///
/// # Errors
///
/// See [`Failure`]: the agent did not answer its status.
pub fn reload_notice_wanted<S: Read + Write>(client: &mut Client<S>) -> Result<bool, Failure> {
    match client.call(&Request::Status)? {
        Response::Status(status) => Ok(reload_may_ask(Path::new(&status.config_file))),
        _ => Err(Failure::UnexpectedAnswer { request: "status" }),
    }
}

/// What `chaveiro reload` prints, and whether the agent still reports problems after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reloaded {
    /// The text to print.
    pub report: String,
    /// True when the configuration loaded but some of what it names did not: the command
    /// exits with status 1, as a script that reloads after an edit expects.
    pub problems_left: bool,
}

/// Asks the agent to read its configuration again.
///
/// # Errors
///
/// See [`Failure`]: the agent refused the file, or the approval its edit needed.
pub fn reload<S: Read + Write + Sync>(
    client: &mut Client<S>,
    style: Style,
) -> Result<Reloaded, Failure> {
    match send(client, &Request::Reload, None)? {
        Response::Reloaded { keys, problems } => Ok(Reloaded {
            report: render::reloaded(style, keys, &problems),
            problems_left: !problems.is_empty(),
        }),
        _ => Err(Failure::UnexpectedAnswer { request: Request::Reload.name() }),
    }
}

/// What `chaveiro log` prints, and whether the audit file still follows its hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    /// The entries, for standard output.
    pub listing: String,
    /// What the check of the hash chain found, for standard error: where it breaks, or that
    /// the agent cannot check it. Empty when the chain holds.
    pub findings: String,
    /// True when the chain breaks: the command exits with status 1, as a script that checks
    /// the log expects.
    pub chain_broken: bool,
}

/// The note for an agent that started before the audit log was chained.
fn chain_unchecked_note() -> &'static str {
    tr!("The agent is older than the hash chain of the audit log, so \
         the log was not checked for edits. Restart it to check: `chaveiro stop`, then start \
         `chaveiro-agent` again.\n")
}

/// How long the code of a one-time field stays good, as the notice after `vault get`.
fn code_lifetime_notice(seconds: u32) -> String {
    trn!(
        "The code is good for {seconds} more second.",
        "The code is good for {seconds} more seconds.",
        u64::from(seconds),
        seconds = seconds
    )
}

/// Reads the last `lines` entries of the audit log, and asks the agent to check the log's hash
/// chain: a line edited or removed afterwards breaks it at the next line.
///
/// # Errors
///
/// See [`Failure`]: the agent did not answer, or refused.
pub fn log<S: Read + Write + Sync>(
    client: &mut Client<S>,
    style: Style,
    lines: u32,
    json: bool,
) -> Result<Logged, Failure> {
    let request = Request::AuditTail { limit: lines };
    let Response::AuditTail { records } = send(client, &request, None)? else {
        return Err(Failure::UnexpectedAnswer { request: request.name() });
    };
    let listing = if json {
        render::audit_json_lines(&records)
    } else {
        render::audit_table(style, &records, &chaveiro_platform::local_time::SystemUtcOffsets)
    };
    match send(client, &Request::AuditVerify, None) {
        Ok(Response::AuditChain { breaks }) => Ok(Logged {
            listing,
            findings: render::audit_chain_report(style, &breaks),
            chain_broken: !breaks.is_empty(),
        }),
        Ok(_) => Err(Failure::UnexpectedAnswer { request: Request::AuditVerify.name() }),
        // The entries are good; only the check is not on offer.
        Err(Failure::OlderAgent(_)) => {
            Ok(Logged { listing, findings: chain_unchecked_note().to_owned(), chain_broken: false })
        }
        Err(failure) => Err(failure),
    }
}

/// Answers the agent's questions in the terminal: see [`Client::call_answering`].
pub struct TerminalAnswerer<'a, S> {
    /// Whether a read of the connection would return at once, which while a question is
    /// open means the agent stopped waiting for its answer.
    pub input_pending: InputPending<'a, S>,
    /// Asks the user, giving up once the check it is handed turns true.
    pub answer: &'a mut dyn FnMut(&TerminalAsk, DaemonGaveUp<'_>) -> TerminalAnswer,
}

/// `file` as typed, made absolute against the current directory: the agent runs in
/// another one, and takes absolute paths only. Not resolved further, so a link stays a
/// link and a file that does not exist yet can be named.
///
/// # Errors
/// [`Failure::FileName`] for a name with no absolute form, such as an empty one.
fn absolute_file(option: &str, file: &str) -> Result<String, Failure> {
    let absolute = std::path::absolute(file).map_err(|error| {
        Failure::FileName(format!("({option}): expected a file name | received: {file:?}, {error}"))
    })?;
    absolute.into_os_string().into_string().map_err(|name| {
        Failure::FileName(format!("({option}): expected a path in UTF-8 | received: {name:?}"))
    })
}

/// What `--save` says while the agent's dialog asks about the new vault.
#[must_use]
pub fn approve_new_vault_notice() -> &'static str {
    tr!("Approve the new vault in the chaveiro dialog.")
}

/// A name free for one more vault, for an agent that has one. `None` for an agent without
/// a vault, or one that cannot say: the database is made either way.
fn name_beside_the_vaults<S: Read + Write + Sync>(client: &mut Client<S>) -> Option<String> {
    let Ok(Response::Status(status)) = client.call(&Request::Status) else { return None };
    if status.vault.is_none() && status.vaults.is_empty() {
        return None;
    }
    (2..).map(|n| format!("vault-{n}")).find(|name| status.vaults.iter().all(|v| v.name != *name))
}

/// Refuses `--save` for an agent that has a vault, or that cannot add one.
fn no_vault_to_save_over<S: Read + Write + Sync>(client: &mut Client<S>) -> Result<(), Failure> {
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    if status.vault.is_some() || !status.vaults.is_empty() {
        return Err(Failure::VaultNotReady(
            tr!("(--save): expected an agent without a vault | received: one with a vault; \
                 create the database without --save and change the configuration file")
            .to_owned(),
        ));
    }
    let adds =
        status.capabilities.is_some_and(|listed| listed.iter().any(|name| name == "vault-setup"));
    if !adds {
        return Err(Failure::VaultNotReady(
            tr!("(--save): expected an agent that can add a vault | received: an older one; \
                 restart it with the new version")
            .to_owned(),
        ));
    }
    Ok(())
}

/// What `chaveiro vault export` says while the agent's dialog is open.
#[must_use]
pub fn export_notice(unencrypted: bool) -> &'static str {
    if unencrypted {
        tr!("Approve the export in the chaveiro dialog.")
    } else {
        tr!("Approve the export in the chaveiro dialog, then choose a password for the file \
             there.")
    }
}

/// What `chaveiro vault keepass create` says while the agent's dialog is open.
#[must_use]
pub fn new_database_notice() -> &'static str {
    tr!("Type the new database's master password twice in the chaveiro dialog.")
}

/// What `chaveiro ssh new --source tpm` says while the agent's dialog is open: the PIN is
/// typed there, never on the command line.
#[must_use]
pub fn new_tpm_key_notice(pin: bool) -> &'static str {
    if pin {
        tr!("Type the new key's PIN twice in the chaveiro dialog.")
    } else {
        tr!("Confirm the new TPM key in the chaveiro dialog.")
    }
}

/// What `chaveiro ssh new --source secure-enclave` says while the agent's dialog is open.
#[must_use]
pub fn new_enclave_key_notice() -> &'static str {
    tr!("Confirm the new Secure Enclave key in the chaveiro dialog.")
}

/// What `chaveiro ssh rm` says before the request. Only the daemon knows whether the key is
/// in a device, which it deletes after asking, or a file whose entry it removes.
#[must_use]
pub fn delete_device_key_notice() -> &'static str {
    tr!("A key in the TPM or Secure Enclave is deleted after you confirm in the chaveiro dialog.")
}

/// What `chaveiro ssh add` says when the entry sets something the dialog may ask about.
#[must_use]
pub fn add_key_notice() -> &'static str {
    tr!("If the chaveiro dialog opens, approve the settings the new entry loosens.")
}

/// What `chaveiro vault keepass change-key` says while the agent's dialog is open.
#[must_use]
pub fn change_key_notice(keep_password: bool) -> &'static str {
    if keep_password {
        tr!("Type the current master password in the chaveiro dialog.")
    } else {
        tr!("Type the current master password in the chaveiro dialog, then the new one twice.")
    }
}

/// Whether a question of the agent goes to its dialog. Always, without a terminal to
/// offer: the dialog is then the only way, and the request says so if it cannot open.
/// With one, only when the agent says a dialog can open; otherwise the terminal shows
/// its own prompt.
fn the_dialog_asks<S: Read + Write>(
    client: &mut Client<S>,
    offers_terminal: bool,
) -> Result<bool, Failure> {
    if !offers_terminal {
        return Ok(true);
    }
    match client.call(&Request::Status)? {
        Response::Status(status) => Ok(status.prompter_available),
        _ => Err(Failure::UnexpectedAnswer { request: "status" }),
    }
}

/// Asks the daemon how the vault is, and when it is locked tells the user that the
/// request about to be sent opens the dialog for the master password.
fn announce_a_locked_vault<S: Read + Write>(
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    offers_terminal: bool,
) -> Result<(), Failure> {
    match client.call(&Request::VaultStatus)? {
        Response::Vault(vault) => {
            if vault.state == VaultState::Locked && the_dialog_asks(client, offers_terminal)? {
                notice(unlock_notice());
            }
            Ok(())
        }
        _ => Err(Failure::UnexpectedAnswer { request: "vault-status" }),
    }
}

/// How far back `status` looks for requests from WSL that a key refused.
const WSL_REFUSAL_WINDOW: Duration = Duration::from_secs(24 * 3600);

/// How many of the newest audit records it reads for them.
const WSL_REFUSAL_RECORDS: u32 = 200;

/// The keys that refused a request from WSL lately and still do not allow it. Empty also
/// when the agent cannot say: the status stands without the hint.
fn wsl_refusals<S: Read + Write>(client: &mut Client<S>) -> Vec<String> {
    let tail = Request::AuditTail { limit: WSL_REFUSAL_RECORDS };
    let Ok(Response::AuditTail { records }) = client.call(&tail) else { return Vec::new() };
    let mut keys = refused_from_wsl(&records, SystemTime::now());
    if keys.is_empty() {
        return keys;
    }
    if let Ok(Response::SshKeys { keys: served }) = client.call(&Request::SshKeys) {
        keys.retain(|name| {
            !served.iter().any(|key| {
                &key.name == name && key.policy.origins.iter().any(|origin| origin == "wsl")
            })
        });
    }
    keys
}

/// The names of the keys `records` shows refusing WSL for its origin within the window.
fn refused_from_wsl(records: &[AuditRecord], now: SystemTime) -> Vec<String> {
    let from_wsl = |origin: &str| origin == "wsl" || origin.starts_with("wsl:");
    let mut keys: Vec<String> = records
        .iter()
        .filter(|record| {
            record.event.reason.as_deref() == Some("origin-not-allowed")
                && record.event.origin.as_deref().is_some_and(from_wsl)
                && parse_rfc3339_utc(&record.time).is_some_and(|time| {
                    now.duration_since(time).is_ok_and(|age| age <= WSL_REFUSAL_WINDOW)
                })
        })
        .filter_map(|record| record.event.subject.clone())
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Asks the daemon why it serves no key.
fn why_no_keys<S: Read + Write>(client: &mut Client<S>) -> Result<render::NoKeys, Failure> {
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    Ok(render::NoKeys::of(&status))
}

/// Asks the daemon whether key `key` is locked, and when it is tells the user that the
/// request about to be sent opens the dialog for its passphrase. An unknown key is left
/// to the request to report.
fn announce_a_locked_key<S: Read + Write>(
    client: &mut Client<S>,
    key: &str,
    notice: &mut dyn FnMut(&str),
    offers_terminal: bool,
) -> Result<(), Failure> {
    let Response::SshKeys { keys } = client.call(&Request::SshKeys)? else {
        return Err(Failure::UnexpectedAnswer { request: "ssh-keys" });
    };
    let locked =
        keys.iter().any(|served| served.name == key && served.state == SshKeyState::Locked);
    if locked && the_dialog_asks(client, offers_terminal)? {
        notice(&tr!("Type the passphrase of {key} in the chaveiro dialog.", key = key));
    }
    Ok(())
}

/// A field `vault get` released, its value moved out of the message into a buffer that is
/// pinned in RAM once [`crate::hardening::harden_for`] has run, and wiped when it is
/// dropped. `--copy` holds it for as long as the clipboard keeps it, so it must not reach
/// swap in the meantime.
pub struct ReleasedField {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The field, as the agent names it.
    pub field: String,
    /// The value, UTF-8 as it arrived.
    value: SecretBytes,
    /// For `totp`: how many seconds the code stays valid.
    pub seconds_remaining: Option<u32>,
}

impl ReleasedField {
    /// Moves the value of `received` into pinned memory. The message's own buffer is wiped
    /// as `received` is dropped here.
    #[must_use]
    pub fn pin(received: VaultFieldValue) -> Self {
        let VaultFieldValue { item, item_id, field, value, seconds_remaining } = received;
        // `to_vec` allocates exactly the length, so the bytes are not moved once pinned.
        let value = SecretBytes::new(value.expose().as_bytes().to_vec());
        Self { item, item_id, field, value, seconds_remaining }
    }

    /// The value.
    #[must_use]
    pub fn value(&self) -> &str {
        // The bytes came from a `String`, so they are UTF-8; the fallback is never taken.
        std::str::from_utf8(self.value.expose()).unwrap_or_default()
    }
}

impl fmt::Debug for ReleasedField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReleasedField")
            .field("item", &self.item)
            .field("field", &self.field)
            .field("value", &self.value)
            .finish_non_exhaustive()
    }
}

/// The same JSON as the agent's [`VaultFieldValue`], which `vault get --json` prints.
impl Serialize for ReleasedField {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("item", &self.item)?;
        map.serialize_entry("item_id", &self.item_id)?;
        map.serialize_entry("field", &self.field)?;
        map.serialize_entry("value", self.value())?;
        if let Some(seconds) = self.seconds_remaining {
            map.serialize_entry("seconds_remaining", &seconds)?;
        }
        map.end()
    }
}

/// The value of a field and a newline, in a buffer that is wiped and never grows: a copy
/// a reallocation left behind would not be wiped.
fn value_line(field: &ReleasedField) -> Zeroizing<String> {
    secret_line(field.value())
}

/// The most bytes JSON escaping makes of one byte: a control character becomes `\u00XX`.
const JSON_ESCAPE_GROWTH: usize = 6;

/// More than the keys, quotes, indentation, separators, `seconds_remaining` and the final
/// newline of [`ReleasedField`]'s pretty JSON take, which is about 120 bytes.
const RELEASED_FIELD_JSON_OVERHEAD: usize = 256;

/// The most bytes the pretty JSON of `field` and a newline can take.
fn released_field_json_bound(field: &ReleasedField) -> Option<usize> {
    [field.item.len(), field.item_id.len(), field.field.len(), field.value.expose().len()]
        .into_iter()
        .try_fold(RELEASED_FIELD_JSON_OVERHEAD, |total, length| {
            total.checked_add(length.checked_mul(JSON_ESCAPE_GROWTH)?)
        })
}

/// Writes into a vector's spare capacity and refuses what would not fit, so the vector is
/// never reallocated: a reallocation would free the old buffer without wiping it.
struct WithinCapacity<'a>(&'a mut Vec<u8>);

impl Write for WithinCapacity<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > self.0.capacity() - self.0.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "(secret buffer): expected room for the write | received: a full buffer",
            ));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The pretty JSON of `field` and a newline, as `vault get --json` prints it, in a buffer
/// that is wiped and never grows: its capacity is the bound computed up front, and a write
/// past it fails rather than reallocate and leave an unwiped copy behind. Empty if it
/// cannot be made, as [`pretty_json`] is.
fn released_field_json(field: &ReleasedField) -> Zeroizing<String> {
    let mut json = Zeroizing::new(Vec::new());
    let reserved =
        released_field_json_bound(field).is_some_and(|bound| json.try_reserve_exact(bound).is_ok());
    if !reserved
        || serde_json::to_writer_pretty(WithinCapacity(&mut json), field).is_err()
        || WithinCapacity(&mut json).write_all(b"\n").is_err()
    {
        return Zeroizing::new(String::new());
    }
    // Moves the buffer out without copying it; what is left behind is empty.
    match String::from_utf8(std::mem::take(&mut *json)) {
        Ok(text) => Zeroizing::new(text),
        // serde_json writes UTF-8 only; the bytes are wiped all the same.
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            Zeroizing::new(String::new())
        }
    }
}

/// The fields `vault get` prints without asking the user first: the ones that are not
/// secret. Every other field, a custom field included, follows `cli_gate` in the agent.
/// The agent knows a field by its name in any case.
const PLAIN_FIELDS: [&str; 4] = ["username", "uri", "public-key", "fingerprint"];

/// Whether `field`, as `vault get` takes it, is not a secret.
#[must_use]
pub fn is_plain_field(field: &str) -> bool {
    PLAIN_FIELDS.iter().any(|plain| plain.eq_ignore_ascii_case(field))
}

/// Refuses `command` before anything is sent when it would print a secret field on a
/// terminal: what is printed there stays in the scrollback and in whatever records the
/// session. `--show` says that is meant, `--copy` puts the field on the clipboard instead,
/// and standard output that is piped or redirected needs neither. A field that is not
/// secret prints anywhere.
///
/// # Errors
/// [`Failure::SecretOnTerminal`], naming the field and the two ways out.
pub fn refuse_a_secret_on_a_terminal(
    command: &Command,
    stdout_is_terminal: bool,
) -> Result<(), Failure> {
    match command {
        Command::VaultGet { field, copy: false, show: false, .. }
            if stdout_is_terminal && !is_plain_field(field) =>
        {
            Err(Failure::SecretOnTerminal { field: field.clone() })
        }
        _ => Ok(()),
    }
}

/// A field `vault get --copy` released, with how long the clipboard may keep it.
pub struct FieldToCopy {
    /// The field and its value.
    pub field: ReleasedField,
    /// `clipboard_clear` of the agent's configuration, in seconds. `None` from an agent that
    /// does not say.
    pub keep_for_seconds: Option<u64>,
}

/// Carries out `vault get --copy` up to the field: the same requests as a `vault get` that
/// prints, but the value is handed back instead of rendered, for the caller to put on the
/// clipboard. The agent's status comes first, as for any command that may open a dialog,
/// and gives the time the clipboard keeps a secret.
///
/// # Errors
/// [`Failure::NotForTheDaemon`] for a command that is not `vault get --copy`; otherwise as
/// [`execute`].
pub fn fetch_field_to_copy<S: Read + Write + Sync>(
    command: &Command,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<FieldToCopy, Failure> {
    let Command::VaultGet { item, field, copy: true, previous, .. } = command else {
        return Err(Failure::NotForTheDaemon);
    };
    let offers_terminal = terminal.is_some();
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    if vault.state == VaultState::Locked && the_dialog_asks(client, offers_terminal)? {
        notice(unlock_notice());
    }
    let request = release_request(item, field, *previous);
    match send(client, &request, terminal)? {
        Response::VaultField(released) => {
            let released = ReleasedField::pin(released);
            if let Some(seconds) = released.seconds_remaining {
                notice(&code_lifetime_notice(seconds));
            }
            Ok(FieldToCopy { field: released, keep_for_seconds: vault.clipboard_clear_seconds })
        }
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

/// Asks the agent for the `fields` that `program` is to be started with, unlocking a locked
/// vault as `vault get` does.
///
/// # Errors
/// As [`execute`].
pub fn fetch_fields_for_program<S: Read + Write + Sync>(
    program: String,
    fields: Vec<VaultRunField>,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Vec<VaultFieldValue>, Failure> {
    let offers_terminal = terminal.is_some();
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    if vault.state == VaultState::Locked && the_dialog_asks(client, offers_terminal)? {
        notice(unlock_notice());
    }
    let request = Request::VaultRun { program, fields };
    match send(client, &request, terminal)? {
        Response::VaultRun { fields } => Ok(fields),
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

/// Asks the agent for the credential Git wants, unlocking a locked vault as `vault get`
/// does. `None` when no login matches, so that Git goes on to what it tries next.
///
/// # Errors
/// As [`execute`].
pub fn fetch_git_credential<S: Read + Write + Sync>(
    query: VaultCredentialQuery,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Option<VaultCredential>, Failure> {
    let offers_terminal = terminal.is_some();
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    if vault.state == VaultState::Locked && the_dialog_asks(client, offers_terminal)? {
        notice(unlock_notice());
    }
    let request = Request::VaultCredential { query };
    match send(client, &request, terminal) {
        Ok(Response::VaultCredential(credential)) => Ok(Some(credential)),
        Ok(_) => Err(Failure::UnexpectedAnswer { request: request.name() }),
        Err(Failure::Call(CallError::Refused(refusal)))
            if refusal.reason.as_deref() == Some(NO_LOGIN_REASON) =>
        {
            notice(&refusal.message);
            Ok(None)
        }
        Err(failure) => Err(failure),
    }
}

/// Sends `request`, answering the agent's questions in `terminal` when there is one, and
/// reads the refusals a client has to explain differently.
fn send<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: &Request,
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Response, Failure> {
    let response = match terminal {
        Some(terminal) => client.call_answering(request, terminal.input_pending, terminal.answer),
        None => client.call(request),
    };
    response.map_err(|error| match error {
        CallError::Refused(refusal) if refusal.code == ErrorCode::KdfChanged => {
            let command = "chaveiro vault login --accept-kdf-change";
            Failure::KdfChanged {
                refusal,
                command: render::in_vault(command, client.named_vault()),
            }
        }
        CallError::Refused(refusal) if refusal.code == ErrorCode::UnknownRequest => {
            Failure::OlderAgent(refusal)
        }
        CallError::Refused(refusal) => match sso_login_command(refusal.reason.as_deref()) {
            Some(command) => Failure::SsoRequired {
                refusal,
                command: render::in_vault(&command, client.named_vault()),
            },
            None => Failure::Call(CallError::Refused(refusal)),
        },
        other => Failure::Call(other),
    })
}

/// What `chaveiro vault login --api-key` says while the agent's dialog is open.
#[must_use]
pub fn api_key_login_notice() -> &'static str {
    tr!("Once the server takes the key, type the master password in the chaveiro dialog.")
}

/// Carries out `chaveiro vault login --api-key`: asks the daemon whether a login is due,
/// and only then calls `read_key` for the key and sends it. The answer and the rest work
/// as in [`execute`].
///
/// # Errors
/// [`Failure::ApiKeyInput`] when `read_key` fails; otherwise as [`execute`].
pub fn login_with_api_key<S: Read + Write + Sync>(
    client: &mut Client<S>,
    accept_kdf_change: bool,
    read_key: &mut dyn FnMut() -> Result<ApiKeyInput, String>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    // Nothing is read for a vault without an account: the key would be typed for a refusal.
    if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    // Nothing is read while the session holds: the key would only be typed for nothing.
    if vault.state != VaultState::LoggedOut && !vault.login_required {
        return Ok(Zeroizing::new(render::vault_logged_in(&vault, false, client.named_vault())));
    }
    let ApiKeyInput { client_id, client_secret } = read_key().map_err(Failure::ApiKeyInput)?;
    if the_dialog_asks(client, terminal.is_some())? {
        notice(api_key_login_notice());
    }
    let request = Request::VaultLoginApiKey { client_id, client_secret, accept_kdf_change };
    match send(client, &request, terminal)? {
        Response::Vault(vault) => {
            Ok(Zeroizing::new(render::vault_logged_in(&vault, true, client.named_vault())))
        }
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

/// What `chaveiro vault add`, `edit` and `rm` say while the agent's dialog is open.
#[must_use]
pub fn write_notice() -> &'static str {
    tr!("Approve the change in the chaveiro dialog.")
}

/// A new random password made to `rules`, here: `vault generate` needs no agent.
///
/// # Errors
/// [`Failure::PasswordInput`] for rules no password can meet, saying which.
pub fn generate_password(rules: &PasswordRules) -> Result<Zeroizing<String>, Failure> {
    let rules = generator::PasswordRules {
        // Past `usize` on no platform this runs on; the generator refuses it anyway.
        length: usize::try_from(rules.length).unwrap_or(usize::MAX),
        lowercase: rules.lowercase,
        uppercase: rules.uppercase,
        digits: rules.digits,
        symbols: rules.symbols,
        avoid_ambiguous: rules.avoid_ambiguous,
    };
    generator::generate_password(&rules, &mut rand_core::UnwrapErr(getrandom::SysRng))
        .map_err(|error| Failure::PasswordInput(error.to_string()))
}

/// `password` and a newline, in a buffer that is wiped and never grows.
#[must_use]
pub fn secret_line(password: &str) -> Zeroizing<String> {
    let mut line = Zeroizing::new(String::with_capacity(password.len() + 1));
    line.push_str(password);
    line.push('\n');
    line
}

/// The password a write sends: made here, or read by `read_password` for the item named
/// `item`. Returns it, and whether it was generated.
fn password_from(
    source: PasswordSource,
    item: &str,
    read_password: &mut dyn FnMut(PasswordSource, &str) -> Result<SecretText, String>,
) -> Result<(SecretText, bool), Failure> {
    match source {
        PasswordSource::Generate(rules) => {
            let password = generate_password(&rules)?;
            Ok((SecretText::new(String::from(password.as_str())), true))
        }
        PasswordSource::Prompt | PasswordSource::Stdin => {
            let password = read_password(source, item).map_err(Failure::PasswordInput)?;
            Ok((password, false))
        }
    }
}

/// Reads one secret without echo: given the prompt, and what it is for error messages.
pub type ReadHiddenValue<'a> = &'a mut dyn FnMut(&str, &str) -> Result<SecretText, String>;

/// Reads a secret a write asks for: given the secret, the prompt to type it after, and what
/// it is for error messages. Typed without echo, or taken from `--secrets-stdin`.
pub type ReadAskedSecret<'a> =
    &'a mut dyn FnMut(&AskedSecret, &str, &str) -> Result<SecretText, String>;

/// The secrets of `asked` for the item `item`, read with `read_hidden` and handed to
/// `set`, each with the secret it answers.
fn read_asked(
    asked: &[AskedSecret],
    item: &str,
    read_hidden: ReadAskedSecret<'_>,
    set: &mut dyn FnMut(&AskedSecret, SecretText),
) -> Result<(), Failure> {
    for secret in asked {
        // The prompt is for the person at the terminal; `what` names the secret in an error
        // message, which stays English.
        let (prompt, what) = match secret {
            AskedSecret::Totp => {
                (tr!("TOTP secret for {item}: ", item = item), "TOTP secret".to_owned())
            }
            AskedSecret::HiddenField { name, .. } => (
                tr!("Value of hidden field {name} for {item}: ", name = name, item = item),
                format!("hidden field {name}"),
            ),
            AskedSecret::CardNumber => {
                (tr!("Card number for {item}: ", item = item), "card number".into())
            }
            AskedSecret::CardCode => {
                (tr!("Security code for {item}: ", item = item), "security code".to_owned())
            }
            AskedSecret::IdentityField(field) => (field.prompt(item), field.label().to_lowercase()),
            AskedSecret::Notes => (tr!("Notes for {item}: ", item = item), "notes".to_owned()),
        };
        // Without a terminal to type in, say how a script gives this secret instead.
        let typed = read_hidden(secret, &prompt, &what).map_err(|error| {
            Failure::PasswordInput(format!(
                "{error}; a script gives it with {}",
                secret.stdin_form()
            ))
        })?;
        set(secret, typed);
    }
    Ok(())
}

/// A `set` for [`read_asked`] that puts the secrets every kind of item shares, and a
/// login's TOTP secret, in `totp`, `notes` and `fields`.
fn set_login_secret<'a>(
    mut totp: Option<&'a mut Option<SecretText>>,
    notes: &'a mut Option<SecretText>,
    fields: &'a mut [VaultCustomField],
) -> impl FnMut(&AskedSecret, SecretText) + 'a {
    move |secret, value| match secret {
        AskedSecret::Totp => {
            if let Some(totp) = totp.as_deref_mut() {
                *totp = Some(value);
            }
        }
        AskedSecret::Notes => *notes = Some(value),
        AskedSecret::HiddenField { index, .. } => {
            if let Some(field) = fields.get_mut(*index) {
                field.value = value;
            }
        }
        // The parser asks for these with their own types only.
        AskedSecret::CardNumber | AskedSecret::CardCode | AskedSecret::IdentityField(_) => {}
    }
}

/// The request that saves `item`: the user's own, or an organization's in `place`.
fn create_request(item: VaultNewItem, place: Option<&ItemPlace>) -> Request {
    if let Some(ItemPlace { organization, collections }) = place {
        return Request::VaultCreateInCollections {
            organization: organization.clone(),
            collections: collections.clone(),
            item,
        };
    }
    match item {
        VaultNewItem::Login(login) => Request::VaultCreateLogin { login },
        VaultNewItem::Note(note) => Request::VaultCreateNote { note },
        VaultNewItem::Card(card) => Request::VaultCreateCard { card },
        VaultNewItem::Identity(identity) => Request::VaultCreateIdentity { identity },
    }
}

/// `item` as it is sent, with the secrets of `asked` typed in.
fn typed_new_item(
    item: &NewItem,
    asked: &[AskedSecret],
    read_hidden: ReadAskedSecret<'_>,
) -> Result<VaultNewItem, Failure> {
    let name = item.name().to_owned();
    Ok(match item.clone() {
        NewItem::Note(mut note) => {
            read_asked(
                asked,
                &name,
                read_hidden,
                &mut set_login_secret(None, &mut note.notes, &mut note.fields),
            )?;
            VaultNewItem::Note(note)
        }
        NewItem::Card(mut card) => {
            let (mut number, mut code) = (card.number.take(), card.code.take());
            let mut set_fields = set_login_secret(None, &mut card.notes, &mut card.fields);
            read_asked(asked, &name, read_hidden, &mut |secret, value| match secret {
                AskedSecret::CardNumber => number = Some(value),
                AskedSecret::CardCode => code = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            VaultNewItem::Card(VaultCard { number, code, ..card })
        }
        NewItem::Identity(identity) => {
            let mut identity = *identity;
            let mut fields = identity.identity.clone();
            let mut set_fields = set_login_secret(None, &mut identity.notes, &mut identity.fields);
            read_asked(asked, &name, read_hidden, &mut |secret, value| match secret {
                AskedSecret::IdentityField(field) => *field.slot(&mut fields) = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            VaultNewItem::Identity(VaultIdentity { identity: fields, ..identity })
        }
    })
}

/// The request that edits `item` with `changes`, with the secrets of `asked` typed in.
fn edit_item_request(
    item: &str,
    changes: &ItemChanges,
    asked: &[AskedSecret],
    read_hidden: ReadAskedSecret<'_>,
) -> Result<Request, Failure> {
    let item_name = item.to_owned();
    Ok(match changes.clone() {
        ItemChanges::Note(mut changes) => {
            let mut set = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            Request::VaultEditNote { item: item_name, changes }
        }
        ItemChanges::Card(mut changes) => {
            let (mut number, mut code) = (changes.number.take(), changes.code.take());
            let mut set_fields = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut |secret, value| match secret {
                AskedSecret::CardNumber => number = Some(value),
                AskedSecret::CardCode => code = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            Request::VaultEditCard {
                item: item_name,
                changes: VaultCardChanges { number, code, ..changes },
            }
        }
        ItemChanges::Identity(changes) => {
            let mut changes = *changes;
            let mut fields = changes.identity.clone();
            let mut set_fields = set_login_secret(None, &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut |secret, value| match secret {
                AskedSecret::IdentityField(field) => *field.slot(&mut fields) = Some(value),
                other => set_fields(other, value),
            })?;
            drop(set_fields);
            Request::VaultEditIdentity {
                item: item_name,
                changes: VaultIdentityChanges { identity: fields, ..changes },
            }
        }
        // `--notes` alone is the one secret an SSH key edit types.
        ItemChanges::SshKey(mut changes) => {
            let mut no_fields = Vec::new();
            let mut set = set_login_secret(None, &mut changes.notes, &mut no_fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            Request::VaultEditSshKey { item: item_name, changes }
        }
    })
}

/// Refuses `operation` on a vault that is not unlocked, saying how to unlock it: a write
/// asks for nothing typed before the vault can take it.
fn check_vault_unlocked<S: Read + Write>(
    client: &mut Client<S>,
    operation: &str,
) -> Result<(), Failure> {
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    let offers = VaultOffers::of(&vault);
    // Before the state: a vault that is only read says so, locked or not, and nothing is
    // typed for a write it will refuse.
    if let Some(refusal) = offers.write_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    let (received, command) = match vault.state {
        VaultState::Unlocked => return Ok(()),
        VaultState::Locked => ("locked", "chaveiro vault unlock"),
        VaultState::LoggedOut if offers.unavailable() => {
            return Err(Failure::VaultNotReady(offers.unavailable_words()));
        }
        VaultState::LoggedOut => ("logged out", "chaveiro vault login"),
    };
    Err(Failure::VaultNotReady(format!(
        "({operation}): expected an unlocked vault | received: {received}; `{}` first",
        render::in_vault(command, client.named_vault())
    )))
}

/// Refuses `--field-order` before anything is typed when the agent does not list
/// [`capability::FIELD_ORDER`]: an older agent would save the rest of the edit and leave
/// the order as it was, without a word.
fn check_orders_fields<S: Read + Write>(client: &mut Client<S>) -> Result<(), Failure> {
    check_agent_lists(client, "--field-order", capability::FIELD_ORDER, "the order")
}

/// Refuses `--folder` and `--no-folder` before anything is typed when the agent does not
/// list [`capability::FOLDER`]: an older agent would save the item where it was.
fn check_takes_folders<S: Read + Write>(client: &mut Client<S>) -> Result<(), Failure> {
    check_agent_lists(client, "--folder", capability::FOLDER, "the folder")
}

/// Refuses `ssh new --folder` and `ssh import --folder` before anything is typed when the
/// agent does not list [`capability::NEW_KEY_FOLDER`]: an older agent would save the key in
/// no folder. [`capability::FOLDER`] is not enough, as an agent with it only files the
/// items `vault add` and `vault edit` write.
fn check_new_key_takes_folders<S: Read + Write>(client: &mut Client<S>) -> Result<(), Failure> {
    check_agent_lists(client, "--folder", capability::NEW_KEY_FOLDER, "the folder")
}

/// Refuses `option` before anything is typed when the agent does not list `request`: an
/// agent older than `since` does not know it.
fn check_knows_request<S: Read + Write>(
    client: &mut Client<S>,
    option: &str,
    request: &str,
    since: &str,
) -> Result<(), Failure> {
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    if status.capabilities.unwrap_or_default().iter().any(|name| name == request) {
        return Ok(());
    }
    Err(Failure::OlderAgent(ControlError::new(
        ErrorCode::UnknownRequest,
        format!(
            "({option}): expected an agent that lists {request} | received: one that does \
             not, older than {since}; nothing was sent"
        ),
    )))
}

/// Refuses `option` unless the agent lists `capability`; an agent without it would save
/// the write without `dropped`.
fn check_agent_lists<S: Read + Write>(
    client: &mut Client<S>,
    option: &str,
    capability: &str,
    dropped: &str,
) -> Result<(), Failure> {
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    let listed = status.capabilities.unwrap_or_default();
    if listed.iter().any(|name| name == capability) {
        return Ok(());
    }
    Err(Failure::OlderAgent(ControlError::new(
        ErrorCode::UnknownRequest,
        format!(
            "({option}): expected an agent that lists {capability} | received: one that does \
             not, which would save the item without {dropped}; nothing was sent"
        ),
    )))
}

/// The name of the vault an agent older than [`capability::VAULT_NAMES`] has: the one
/// `[vault]` reads as.
const OLDER_AGENTS_VAULT: &str = "default";

/// Names `vault`, the one `--vault` gave, in every request `client` sends from now on.
/// An agent that does not list [`capability::VAULT_NAMES`] ignores the name and answers
/// for its one vault, so it is refused before any vault request is sent, unless the name
/// is that vault's.
///
/// # Errors
///
/// [`Failure::OlderAgent`] for such an agent and another name; the status could not be
/// read.
pub fn name_the_vault<S: Read + Write>(
    client: &mut Client<S>,
    vault: Option<&str>,
) -> Result<(), Failure> {
    let Some(vault) = vault else {
        return Ok(());
    };
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    if status.capabilities.unwrap_or_default().iter().any(|name| name == capability::VAULT_NAMES) {
        client.name_vault(Some(vault.to_owned()));
        return Ok(());
    }
    if vault == OLDER_AGENTS_VAULT {
        return Ok(());
    }
    Err(Failure::OlderAgent(ControlError::new(
        ErrorCode::UnknownRequest,
        format!(
            "(--vault {vault:?}): expected an agent that lists {} | received: one that does \
             not, which serves one vault, called {OLDER_AGENTS_VAULT:?}; nothing was sent",
            capability::VAULT_NAMES
        ),
    )))
}

/// What `chaveiro ssh new` and `ssh import` say while the agent's dialog is open.
#[must_use]
pub fn new_key_notice() -> &'static str {
    tr!("Approve the new key in the chaveiro dialog.")
}

/// Reads the private key file `file` for `ssh import`, asking `read_hidden` for its
/// passphrase when it is encrypted, and decrypts it here: the agent gets the key
/// unencrypted, as the vault stores it.
///
/// # Errors
/// [`Failure::KeyInput`] for a file that cannot be read or decrypted; the message names
/// the file, never its content or the passphrase.
pub fn read_key_file(file: &str, read_hidden: ReadHiddenValue<'_>) -> Result<NewKey, Failure> {
    let key_file = KeyFile::read(Path::new(file))
        .map_err(|error| Failure::KeyInput(unreadable_import_words(file, &error)))?;
    let passphrase = if key_file.is_encrypted() {
        let typed = read_hidden(&tr!("Passphrase for {file}: ", file = file), "passphrase")
            .map_err(Failure::KeyInput)?;
        Some(typed)
    } else {
        None
    };
    key_file.into_new_key(passphrase.as_ref().map(SecretText::expose)).map_err(|error| {
        Failure::KeyInput(match error {
            UnlockError::WrongSecret => format!(
                "(ssh import {file}): expected the passphrase of the key | received: one that \
                 does not decrypt it; nothing was sent"
            ),
            other => format!("(ssh import {file}): {other}"),
        })
    })
}

/// Why `ssh import` cannot read `file`. A FIDO security key file is told where it goes
/// instead: the vault stores private keys, and this one has none to store, so the agent
/// serves the file itself from a configuration entry.
fn unreadable_import_words(file: &str, error: &KeyError) -> String {
    let words = format!("(ssh import {file}) {error}");
    if matches!(error, KeyError::SecurityKey) {
        format!(
            "{words}; the vault cannot hold it. To serve the file, add a [keys.<name>] entry \
             with source = \"security-key\" and path = \"{file}\" to the configuration"
        )
    } else {
        words
    }
}

/// The name `ssh import` gives a key when none is given: its comment, else the file's
/// name without its directory and extension.
fn imported_key_name(file: &str, key: &NewKey) -> String {
    let comment = key.comment().trim();
    if !comment.is_empty() {
        return comment.to_owned();
    }
    let path = Path::new(file);
    path.file_stem().map_or_else(|| file.to_owned(), |stem| stem.to_string_lossy().into_owned())
}

/// Carries out `chaveiro ssh new` or `ssh import`. Checks first that the vault is
/// unlocked, so that no passphrase is typed for nothing; for an import, reads and decrypts
/// the key file with [`read_key_file`] and sends the key unencrypted, then sends the new
/// key. The agent makes a generated key only once the user approves.
///
/// # Errors
/// [`Failure::VaultNotReady`] for a vault that is not unlocked; [`Failure::KeyInput`]
/// for a key file that cannot be read; otherwise as [`execute`].
pub fn create_ssh_key<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    read_hidden: ReadHiddenValue<'_>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::NewSshKey {
        return Err(Failure::NotForTheDaemon);
    }
    check_vault_unlocked(client, row.words)?;
    let folder = match command {
        Command::SshNew { key, .. } => key.folder.as_deref(),
        Command::SshImport { folder, .. } => folder.as_deref(),
        _ => None,
    };
    // Before the key file's passphrase is typed: an older agent would save the key in no
    // folder.
    if folder.is_some_and(|folder| !folder.is_empty()) {
        check_new_key_takes_folders(client)?;
    }
    let key = match command {
        Command::SshNew { key, .. } => key.clone(),
        Command::SshImport { file, name, notes, favorite, policy, folder, .. } => {
            let read = read_key_file(file, read_hidden)?;
            VaultNewSshKey {
                name: name.clone().unwrap_or_else(|| imported_key_name(file, &read)),
                // A copy the request wipes; `read` wipes its own when dropped.
                material: SshKeyMaterial::Import {
                    private_key: SecretText::new(read.private_key().to_owned()),
                },
                notes: notes.clone(),
                favorite: *favorite,
                policy: policy.clone(),
                folder: folder.clone(),
            }
        }
        _ => return Err(Failure::NotForTheDaemon),
    };
    if the_dialog_asks(client, terminal.is_some())? {
        notice(new_key_notice());
    }
    let request = Request::VaultCreateSshKey { key };
    match send(client, &request, terminal)? {
        Response::VaultSshKeyCreated(answer) => {
            Ok(Zeroizing::new(printed(json, &answer, |answer| {
                render::ssh_key_created(answer, client.named_vault())
            })))
        }
        _ => Err(Failure::UnexpectedAnswer { request: request.name() }),
    }
}

/// Carries out `chaveiro vault add`, `edit` or `rm`. Checks first that the vault is
/// unlocked, so that no secret is typed for nothing, then reads or makes the password
/// with `read_password`, reads the other secrets given without a value with
/// `read_hidden`, and sends the write. The answer and the rest work as in [`execute`].
///
/// # Errors
/// [`Failure::VaultNotReady`] for a vault that is not unlocked;
/// [`Failure::PasswordInput`] when a secret could not be had; otherwise as [`execute`].
pub fn write_to_vault<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    read_password: &mut dyn FnMut(PasswordSource, &str) -> Result<SecretText, String>,
    read_hidden: ReadAskedSecret<'_>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::Write {
        return Err(Failure::NotForTheDaemon);
    }
    check_vault_unlocked(client, row.command_name())?;
    let chosen = client.named_vault().map(str::to_owned);
    let chosen = chosen.as_deref();
    if let Command::VaultMove { item, to, into, keep, .. } = command {
        let target = MoveTarget { to, into: into.as_deref(), keep };
        return move_in_vault(client, item, &target, json, notice, terminal);
    }
    if let Command::VaultImport { file, format, columns, duplicates, dry_run } = command {
        let request = Request::VaultImport {
            file: absolute_file("vault import", file)?,
            format: *format,
            columns: columns.clone(),
            duplicates: *duplicates,
            dry_run: *dry_run,
            prompt: *dry_run,
        };
        return import_into_vault(client, request, json, notice, terminal);
    }
    // An agent older than one of the next four kinds of command answers unknown-request
    // before any dialog, so none of them asks what the agent lists.
    if let Command::VaultKeepassSettingsSet { changes, .. } = command {
        let request = Request::VaultKeepassSettingsSet { changes: changes.clone() };
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultKeepassSettingsChanged(answer) => {
                Some(printed(json, &answer, |answer| {
                    render::keepass_settings_changed(answer, chosen)
                }))
            }
            _ => None,
        });
    }
    if let Command::VaultTrashEmpty = command {
        let request = Request::VaultTrashEmpty;
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultTrashEmptied(answer) => {
                Some(printed(json, &answer, |answer| render::vault_trash_emptied(answer, chosen)))
            }
            _ => None,
        });
    }
    if let Some((request, change)) = history_request(command) {
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultHistoryWritten(answer) => Some(printed(json, &answer, |answer| {
                render::vault_history_written(change, answer, chosen)
            })),
            _ => None,
        });
    }
    if let Some((request, change)) = folder_request(command) {
        return ask_for_a_write(client, &request, notice, terminal, |response| match response {
            Response::VaultFolderWritten(answer) => Some(printed(json, &answer, |answer| {
                render::vault_folder_written(change, answer, chosen)
            })),
            _ => None,
        });
    }
    let orders_fields = match command {
        Command::VaultEdit { changes, .. } => changes.field_order.is_some(),
        Command::VaultEditItem { changes, .. } => changes.field_order().is_some(),
        _ => false,
    };
    if orders_fields {
        check_orders_fields(client)?;
    }
    let names_folder = match command {
        Command::VaultAdd { login, .. } => login.folder.is_some(),
        Command::VaultEdit { changes, .. } => changes.folder.is_some(),
        Command::VaultAddItem { item, .. } => item.folder().is_some(),
        Command::VaultEditItem { changes, .. } => changes.folder().is_some(),
        _ => false,
    };
    if names_folder {
        check_takes_folders(client)?;
    }
    // Before anything is typed: an agent older than the request would refuse it after.
    if matches!(command, Command::VaultEditItem { changes: ItemChanges::SshKey(_), .. }) {
        check_knows_request(client, "--type ssh-key", "vault-edit-ssh-key", "the SSH key edit")?;
    }
    if matches!(
        command,
        Command::VaultAdd { place: Some(_), .. } | Command::VaultAddItem { place: Some(_), .. }
    ) {
        let request = "vault-create-in-collections";
        check_knows_request(client, "--collection", request, "the organization's new items")?;
    }
    let mut generated = false;
    let (request, written) = match command {
        Command::VaultAdd { login, password, asked, place, .. } => {
            let (password, made) = password_from(*password, &login.name, read_password)?;
            generated = made;
            let mut login = VaultLogin { password: Some(password), ..login.clone() };
            let name = login.name.clone();
            let mut set =
                set_login_secret(Some(&mut login.totp), &mut login.notes, &mut login.fields);
            read_asked(asked, &name, read_hidden, &mut set)?;
            drop(set);
            (
                create_request(VaultNewItem::Login(login), place.as_ref()),
                render::Written::Created(tr!("kind of item" => "login")),
            )
        }
        Command::VaultEdit { item, changes, password, asked, .. } => {
            let mut changes = changes.clone();
            if let Some(source) = password {
                let (password, made) = password_from(*source, item, read_password)?;
                generated = made;
                changes.password = Some(password);
            }
            let mut set =
                set_login_secret(Some(&mut changes.totp), &mut changes.notes, &mut changes.fields);
            read_asked(asked, item, read_hidden, &mut set)?;
            drop(set);
            (Request::VaultEditLogin { item: item.clone(), changes }, render::Written::Edited)
        }
        Command::VaultAddItem { item, asked, place, .. } => {
            let kind = match item {
                NewItem::Note(_) => tr!("kind of item" => "secure note"),
                NewItem::Card(_) => tr!("kind of item" => "card"),
                NewItem::Identity(_) => tr!("kind of item" => "identity"),
            };
            let item = typed_new_item(item, asked, read_hidden)?;
            (create_request(item, place.as_ref()), render::Written::Created(kind))
        }
        Command::VaultEditItem { item, changes, asked, .. } => {
            (edit_item_request(item, changes, asked, read_hidden)?, render::Written::Edited)
        }
        Command::VaultRm { item, .. } => {
            (Request::VaultTrash { item: item.clone() }, render::Written::Trashed)
        }
        Command::VaultRestore { item, .. } => {
            (Request::VaultRestore { item: item.clone() }, render::Written::Restored)
        }
        // The answer says it deleted for good, as one of `vault rm` can.
        Command::VaultTrashDelete { item } => {
            (Request::VaultDelete { item: item.clone() }, render::Written::Trashed)
        }
        _ => return Err(Failure::NotForTheDaemon),
    };
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultWritten(answer) => Some(printed(json, &answer, |answer| {
            render::vault_written(written, answer, generated, chosen)
        })),
        _ => None,
    })
}

/// Sends the write `request`, saying first that a dialog is about to open when one can, and
/// returns the text `answered` makes of the answer; its `None` is an answer of another kind.
fn ask_for_a_write<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: &Request,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
    answered: impl FnOnce(Response) -> Option<String>,
) -> Result<Zeroizing<String>, Failure> {
    if the_dialog_asks(client, terminal.is_some())? {
        notice(write_notice());
    }
    answered(send(client, request, terminal)?)
        .map(Zeroizing::new)
        .ok_or(Failure::UnexpectedAnswer { request: request.name() })
}

/// The request a history write command sends, and what its answer is about; `None` for any
/// other command.
fn history_request(command: &Command) -> Option<(Request, render::HistoryChange)> {
    Some(match command {
        Command::VaultHistoryRestore { item, number, .. } => (
            Request::VaultHistoryRestore { item: item.clone(), number: *number },
            render::HistoryChange::Restored,
        ),
        Command::VaultHistoryRemove { item, number, .. } => (
            Request::VaultHistoryRemove { item: item.clone(), number: *number },
            render::HistoryChange::Removed,
        ),
        _ => return None,
    })
}

/// The request that releases `field` of `item`, or entry `previous` of its password
/// history.
fn release_request(item: &str, field: &str, previous: Option<u32>) -> Request {
    let (item, field) = (item.to_owned(), field.to_owned());
    match previous {
        Some(number) => Request::VaultHistoryPassword { item, number, prompt: true },
        None => Request::VaultGet { item, field, prompt: true },
    }
}

/// The request a folder write command sends, and what its answer is about; `None` for any
/// other command.
fn folder_request(command: &Command) -> Option<(Request, render::FolderChange)> {
    Some(match command {
        Command::VaultFolderCreate { name, into, .. } => (
            Request::VaultFolderCreate { name: name.clone(), parent: into.clone() },
            render::FolderChange::Created,
        ),
        Command::VaultFolderRename { folder, name, .. } => (
            Request::VaultFolderRename { folder: folder.clone(), name: name.clone() },
            render::FolderChange::Renamed,
        ),
        Command::VaultFolderMove { folder, into, .. } => (
            Request::VaultFolderMove { folder: folder.clone(), parent: into.clone() },
            render::FolderChange::Moved,
        ),
        Command::VaultFolderRemove { folder, .. } => {
            (Request::VaultFolderRemove { folder: folder.clone() }, render::FolderChange::Removed)
        }
        Command::VaultFolderRestore { folder, .. } => {
            (Request::VaultFolderRestore { folder: folder.clone() }, render::FolderChange::Restored)
        }
        _ => return None,
    })
}

/// Where `chaveiro vault move` puts the item: the vault, and the item of it to merge into
/// with what to keep of each field the two hold differently.
struct MoveTarget<'a> {
    to: &'a str,
    into: Option<&'a str>,
    keep: &'a [VaultMergePick],
}

/// `chaveiro vault import`: what it would add is printed first, then the daemon asks and
/// writes. A protected export is not read twice, so its password is asked once: the
/// dialog counts what it holds, and the report follows.
fn import_into_vault<S: Read + Write + Sync>(
    client: &mut Client<S>,
    request: Request,
    json: bool,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let chosen = client.named_vault().map(str::to_owned);
    let chosen = chosen.as_deref();
    let mut previewed = false;
    if !json && let Request::VaultImport { dry_run: false, .. } = &request {
        let mut preview = request.clone();
        if let Request::VaultImport { dry_run, .. } = &mut preview {
            *dry_run = true;
        }
        match client.call(&preview)? {
            Response::VaultImport(report) if !report.needs_password => {
                // Nothing to create: the answer is the report, and nothing is asked.
                if report.counts.items() == 0 {
                    return Ok(Zeroizing::new(render::vault_import(&report, chosen)));
                }
                notice(&render::vault_import(&report, chosen));
                previewed = true;
            }
            Response::VaultImport(_) => {}
            _ => return Err(Failure::UnexpectedAnswer { request: "vault-import" }),
        }
    }
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultImport(report) => Some(printed(json, &report, |report| {
            if previewed && report.imported {
                render::vault_imported(report, chosen)
            } else {
                render::vault_import(report, chosen)
            }
        })),
        _ => None,
    })
}

/// `chaveiro vault move`: refused before anything is sent when the agent does not list
/// `vault-move`, or `vault-merge-preview` for a merge (an older agent would move the item
/// as a new one and ignore the item it merges into), then asked of the daemon, which moves
/// the item and asks the user.
fn move_in_vault<S: Read + Write + Sync>(
    client: &mut Client<S>,
    item: &str,
    target: &MoveTarget<'_>,
    json: bool,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let Response::Status(status) = client.call(&Request::Status)? else {
        return Err(Failure::UnexpectedAnswer { request: "status" });
    };
    let capabilities = status.capabilities.unwrap_or_default();
    if !capabilities.iter().any(|name| name == "vault-move") {
        return Err(Failure::OlderAgent(ControlError::new(
            ErrorCode::UnknownRequest,
            "(vault move): expected an agent that lists vault-move | received: one that does \
             not, older than the move between vaults; nothing was sent"
                .to_owned(),
        )));
    }
    if target.into.is_some() && !capabilities.iter().any(|name| name == "vault-merge-preview") {
        return Err(Failure::OlderAgent(ControlError::new(
            ErrorCode::UnknownRequest,
            "(vault move --into): expected an agent that lists vault-merge-preview | received: \
             one that does not, older than the merge into an item; nothing was sent"
                .to_owned(),
        )));
    }
    let request = Request::VaultMove {
        item: item.to_owned(),
        to: target.to.to_owned(),
        into: target.into.map(str::to_owned),
        picks: target.keep.to_vec(),
    };
    ask_for_a_write(client, &request, notice, terminal, |response| match response {
        Response::VaultMoved(answer) => Some(printed(json, &answer, render::vault_moved)),
        _ => None,
    })
}

/// What `chaveiro vault quick-unlock enable` says while the agent's dialog is open.
#[must_use]
pub fn quick_unlock_notice() -> &'static str {
    use chaveiro_core::quick_unlock::Mechanism;
    match Mechanism::of_this_system() {
        Mechanism::TouchId => {
            tr!("Type the master password in the chaveiro dialog, then touch the Touch ID sensor.")
        }
        Mechanism::WindowsHello => {
            tr!("Type the master password in the chaveiro dialog, then pass Windows Hello.")
        }
        Mechanism::TpmPin => {
            tr!("Choose a PIN in the chaveiro dialog, typed twice, then type the master password.")
        }
    }
}

/// Turns quick unlock on: fails early for a vault that does not offer it, reads what the
/// agent holds, fails early where Windows Hello cannot run, has `confirm` show the warning and ask (`--yes` answers for it), then sends
/// the request, whose dialog asks for the master password.
///
/// # Errors
///
/// See [`Failure`]; a refusal at the terminal is [`Failure::QuickUnlockNotAsked`] and sends
/// nothing.
pub fn enable_quick_unlock<S: Read + Write + Sync>(
    client: &mut Client<S>,
    confirm: &mut dyn FnMut(&VaultQuickUnlock) -> Result<bool, String>,
    notice: &mut dyn FnMut(&str),
) -> Result<Zeroizing<String>, Failure> {
    // Before the question at the terminal: a source that cannot seal its key would refuse
    // the answer.
    let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
        return Err(Failure::UnexpectedAnswer { request: "vault-status" });
    };
    if let Some(refusal) = VaultOffers::of(&vault).quick_unlock_refusal() {
        return Err(Failure::NotForThisVault(refusal));
    }
    let held = match send(client, &Request::VaultQuickUnlockStatus, None)? {
        Response::VaultQuickUnlock(held) => held,
        _ => return Err(Failure::UnexpectedAnswer { request: "vault-quick-unlock-status" }),
    };
    if let Some(reason) = &held.unavailable {
        return Err(Failure::QuickUnlockNotAsked(format!(
            "(quick unlock): expected {} ready to use | received: {reason}",
            chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
        )));
    }
    if !confirm(&held).map_err(Failure::QuickUnlockNotAsked)? {
        return Err(Failure::QuickUnlockNotAsked(
            "(quick unlock): expected a yes to turn it on | received: no; nothing changed"
                .to_owned(),
        ));
    }
    notice(quick_unlock_notice());
    match send(client, &Request::VaultQuickUnlockEnable, None)? {
        Response::VaultQuickUnlock(held) => Ok(Zeroizing::new(render::quick_unlock_enabled(&held))),
        _ => Err(Failure::UnexpectedAnswer { request: "vault-quick-unlock-enable" }),
    }
}

/// Sends what `command` needs to the daemon and returns the text to print, in a buffer
/// that is wiped: for `vault get` it is a secret. `notice` is given what the user should
/// read on the side: that a dialog is about to open, how long a code lasts. `terminal`,
/// when there is one, answers what the agent asks in it.
///
/// # Errors
///
/// See [`Failure`]. Commands that need no daemon (`help`, `ssh setup`, `autostart`) are
/// [`Failure::NotForTheDaemon`]; the caller handles them before connecting.
pub fn execute<S: Read + Write + Sync>(
    command: &Command,
    json: bool,
    client: &mut Client<S>,
    style: Style,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Zeroizing<String>, Failure> {
    let row = command.row();
    if row.route != Route::Request {
        return Err(Failure::NotForTheDaemon);
    }
    let offers_terminal = terminal.is_some() && row.may_ask_for_a_secret;
    let request = match command {
        Command::Status => Request::Status,
        Command::SshKeys { .. } => Request::SshKeys,
        Command::SshLock { key } => Request::SshLock { key: key.clone() },
        Command::SshUnlock { key, keep_for } => {
            announce_a_locked_key(client, key, notice, offers_terminal)?;
            Request::SshUnlock { key: key.clone(), keep_for: keep_for.clone() }
        }
        // Approved in the agent's dialog only, where the PIN is typed: no terminal is offered.
        Command::SshTpmNew { name, pin, .. } => {
            notice(new_tpm_key_notice(*pin));
            Request::SshTpmCreate { name: name.clone(), pin: *pin }
        }
        Command::SshEnclaveNew { name, access, .. } => {
            notice(new_enclave_key_notice());
            Request::SshEnclaveCreate { name: name.clone(), access: *access }
        }
        Command::SshAdd(add) => {
            if add.gate.is_some() || add.retain.is_some() || !add.origins.is_empty() {
                notice(add_key_notice());
            }
            Request::SshAdd {
                name: add.name.clone().unwrap_or_default(),
                path: add.file.clone(),
                gate: add.gate.clone(),
                retain: add.retain.clone(),
                origins: add.origins.clone(),
                allow_unencrypted: add.allow_unencrypted,
            }
        }
        Command::BrowserList => Request::BrowserProfiles,
        Command::BrowserRevoke { profile } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::BrowserRevoke { profile: profile.clone() }
        }
        Command::SshTpmRemove { name, .. } => {
            notice(delete_device_key_notice());
            Request::SshTpmDelete { name: name.clone() }
        }
        Command::VaultStatus => Request::VaultStatus,
        Command::VaultUnlock => {
            // Ask first: an unlocked vault opens no dialog, and a locked one opens it
            // somewhere the user may not be looking.
            match client.call(&Request::VaultStatus)? {
                Response::Vault(vault) if vault.state == VaultState::Unlocked => {
                    return Ok(Zeroizing::new(render::vault_unlocked(&vault, false)));
                }
                Response::Vault(vault) if vault.state == VaultState::Locked => {
                    if the_dialog_asks(client, offers_terminal)? {
                        notice(unlock_notice());
                    }
                }
                // A file that cannot be read has nobody to log in to, and the daemon's
                // "logged out" would point at a login that does not exist.
                Response::Vault(vault) if VaultOffers::of(&vault).unavailable() => {
                    return Err(Failure::VaultNotReady(
                        VaultOffers::of(&vault).unavailable_words(),
                    ));
                }
                // A logged-out vault: the unlock itself says what is missing.
                Response::Vault(_) => {}
                _ => return Err(Failure::UnexpectedAnswer { request: "vault-status" }),
            }
            Request::VaultUnlock
        }
        Command::VaultLock => Request::VaultLock,
        Command::VaultLogin { email, accept_kdf_change } => {
            let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
                return Err(Failure::UnexpectedAnswer { request: "vault-status" });
            };
            if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
                return Err(Failure::NotForThisVault(refusal));
            }
            let session_is_good = vault.state != VaultState::LoggedOut && !vault.login_required;
            let same_account = match (email, &vault.account) {
                (Some(asked), Some(held)) => held.eq_ignore_ascii_case(asked.trim()),
                _ => true,
            };
            if session_is_good && same_account {
                return Ok(Zeroizing::new(render::vault_logged_in(
                    &vault,
                    false,
                    client.named_vault(),
                )));
            }
            // Another account than the one on the device opens no dialog: the agent
            // answers that a logout comes first.
            if !session_is_good && the_dialog_asks(client, offers_terminal)? {
                notice(login_notice());
            }
            Request::VaultLogin { email: email.clone(), accept_kdf_change: *accept_kdf_change }
        }
        Command::VaultLoginSso { organization, accept_kdf_change } => {
            let Response::Vault(vault) = client.call(&Request::VaultStatus)? else {
                return Err(Failure::UnexpectedAnswer { request: "vault-status" });
            };
            if let Some(refusal) = VaultOffers::of(&vault).login_refusal() {
                return Err(Failure::NotForThisVault(refusal));
            }
            if vault.state != VaultState::LoggedOut && !vault.login_required {
                return Ok(Zeroizing::new(render::vault_logged_in(
                    &vault,
                    false,
                    client.named_vault(),
                )));
            }
            // The browser opens whoever asks for the master password afterwards.
            notice(if the_dialog_asks(client, offers_terminal)? {
                sso_login_notice()
            } else {
                sso_terminal_login_notice()
            });
            Request::VaultLoginSso {
                organization: organization.clone(),
                accept_kdf_change: *accept_kdf_change,
            }
        }
        Command::VaultLogout => Request::VaultLogout,
        Command::VaultSync => Request::VaultSync,
        Command::VaultApproveSource => Request::VaultApproveSource,
        Command::VaultQuickUnlock(QuickUnlockAction::Status) => Request::VaultQuickUnlockStatus,
        Command::VaultQuickUnlock(QuickUnlockAction::Disable) => Request::VaultQuickUnlockDisable,
        Command::VaultList { search, trash, in_notes, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            if let (true, Some(search)) = (*in_notes, search) {
                Request::VaultSearch { search: search.clone(), prompt: true }
            } else if *trash {
                Request::VaultTrashed { search: search.clone(), prompt: true }
            } else {
                Request::VaultItems { search: search.clone(), prompt: true }
            }
        }
        Command::VaultGet { item, field, previous, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            release_request(item, field, *previous)
        }
        Command::VaultAttachmentGet { item, attachment, output, force } => {
            // Before the agent asks for anything that would not be saved.
            crate::attachment::check_output(output, *force).map_err(Failure::FileName)?;
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultAttachmentGet {
                item: item.clone(),
                attachment: attachment.clone(),
                prompt: true,
            }
        }
        // The agent lists every folder; `--trash` picks among them here.
        Command::VaultFolderList { .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultFolders { prompt: true }
        }
        Command::VaultHistory { item, .. } => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultHistory { item: item.clone(), prompt: true }
        }
        Command::VaultKeepassSettings => {
            announce_a_locked_vault(client, notice, offers_terminal)?;
            Request::VaultKeepassSettings { prompt: true }
        }
        Command::VaultExport { file, format, unencrypted } => {
            let file = absolute_file("vault export", file)?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(export_notice(*unencrypted));
            }
            Request::VaultExport { file, format: *format, unencrypted: *unencrypted }
        }
        Command::VaultKeepassCreate { path, key_file, save } => {
            // Before a database is made that could not be added.
            if *save {
                no_vault_to_save_over(client)?;
            }
            let path = absolute_file("vault keepass create", path)?;
            let key_file =
                key_file.as_deref().map(|file| absolute_file("--key-file", file)).transpose()?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(new_database_notice());
            }
            Request::VaultKeepassCreate { path, key_file }
        }
        Command::VaultKeepassChangeKey { key_file, remove_key_file, keep_password, .. } => {
            let key_file =
                key_file.as_deref().map(|file| absolute_file("--key-file", file)).transpose()?;
            if the_dialog_asks(client, offers_terminal)? {
                notice(change_key_notice(*keep_password));
            }
            Request::VaultKeepassChangeKey {
                key_file,
                remove_key_file: *remove_key_file,
                keep_password: *keep_password,
            }
        }
        Command::Reload => {
            return reload(client, style).map(|reloaded| Zeroizing::new(reloaded.report));
        }
        Command::Stop => Request::Stop,
        Command::Gui => Request::OpenWindow,
        // Refused above: their rows have another route.
        _ => return Err(Failure::NotForTheDaemon),
    };
    let terminal = terminal.filter(|_| offers_terminal);
    let response = send(client, &request, terminal)?;
    let text = match (command, response) {
        (Command::Status, Response::Status(status)) => {
            let mut text = printed(json, &status, |status| render::status(style, status));
            // Only an agent with a WSL endpoint can have refused one, and a script reading
            // `--json` gets the status alone.
            if !json && status.wsl_endpoint.is_some() {
                text.push_str(&render::wsl_refusals_section(&wsl_refusals(client)));
            }
            text
        }
        (Command::SshKeys { format }, Response::SshKeys { keys }) => match format {
            // Nothing served may be an empty configuration or keys that failed to load:
            // only the status knows which.
            KeysFormat::Table if keys.is_empty() => render::no_keys_served(&why_no_keys(client)?),
            KeysFormat::Table => render::keys_table(style, &keys),
            KeysFormat::Json => pretty_json(&keys),
            KeysFormat::Public => render::public_keys(&keys),
        },
        (Command::SshLock { key }, Response::SshLocked { locked }) => {
            render::locked(key.as_deref(), locked)
        }
        (Command::SshUnlock { .. }, Response::SshUnlocked { key, already, remaining_seconds }) => {
            render::ssh_unlocked(&key, already, remaining_seconds)
        }
        (Command::SshTpmNew { .. }, Response::SshTpmCreated { key, pin }) => {
            printed(json, &serde_json::json!({ "key": key, "pin": pin }), |_| {
                render::tpm_key_created(&key, pin)
            })
        }
        (Command::SshEnclaveNew { .. }, Response::SshEnclaveCreated { key, access }) => {
            printed(json, &serde_json::json!({ "key": key, "access": access }), |_| {
                render::enclave_key_created(&key, access)
            })
        }
        (Command::SshAdd(add), Response::SshKeyAdded { key, config_file }) => {
            let entry = ssh_add::entry_text(add).map_err(Failure::KeyInput)?;
            printed(json, &serde_json::json!({ "key": key, "config_file": config_file }), |_| {
                render::file_key_added(&config_file, &entry, &key)
            })
        }
        (Command::BrowserList, Response::BrowserProfiles { profiles, verified }) => printed(
            json,
            &serde_json::json!({ "profiles": profiles, "verified": verified }),
            |_| {
                render::browser_profiles(
                    style,
                    &profiles,
                    verified,
                    &chaveiro_platform::local_time::SystemUtcOffsets,
                )
            },
        ),
        (Command::BrowserRevoke { .. }, Response::BrowserRevoked(profile)) => {
            printed(json, &profile, render::browser_revoked)
        }
        (Command::SshTpmRemove { .. }, Response::SshEntryRemoved { name, path }) => {
            printed(json, &serde_json::json!({ "name": name, "path": path }), |_| {
                render::file_key_removed(&name, &path)
            })
        }
        (Command::SshTpmRemove { .. }, Response::SshEnclaveDeleted { name, fingerprint }) => {
            printed(json, &serde_json::json!({ "name": name, "fingerprint": fingerprint }), |_| {
                render::enclave_key_deleted(&name, &fingerprint)
            })
        }
        (
            Command::SshTpmRemove { .. },
            Response::SshTpmDeleted { name, fingerprint, kept_key_name },
        ) => printed(
            json,
            &serde_json::json!({
                "name": name,
                "fingerprint": fingerprint,
                "kept_key_name": kept_key_name,
            }),
            |_| match &kept_key_name {
                None => render::tpm_key_deleted(&name, &fingerprint),
                Some(kept) => render::tpm_key_entry_removed(&name, &fingerprint, kept),
            },
        ),
        (Command::VaultStatus, Response::Vault(vault)) => {
            printed(json, &vault, |vault| render::vault_status(style, vault))
        }
        (Command::VaultUnlock, Response::Vault(vault)) => render::vault_unlocked(&vault, true),
        (Command::VaultLock, Response::Vault(vault)) => render::vault_locked(&vault),
        (Command::VaultLogin { .. } | Command::VaultLoginSso { .. }, Response::Vault(vault)) => {
            render::vault_logged_in(&vault, true, client.named_vault())
        }
        (Command::VaultLogout, Response::Vault(_)) => render::vault_logged_out(),
        (Command::VaultSync, Response::Vault(vault)) => render::vault_synced(&vault),
        (Command::VaultApproveSource, Response::VaultSourceApproved(approved)) => {
            render::vault_sources_approved(&approved)
        }
        (
            Command::VaultQuickUnlock(QuickUnlockAction::Status),
            Response::VaultQuickUnlock(held),
        ) => printed(json, &held, |held| render::quick_unlock_status(style, held)),
        (Command::VaultQuickUnlock(QuickUnlockAction::Disable), Response::VaultQuickUnlock(_)) => {
            render::quick_unlock_disabled()
        }
        (Command::VaultList { search, trash, folder, .. }, Response::VaultItems { items }) => {
            printed(json, &in_folder(items, folder.as_deref()), |shown| {
                if *trash {
                    render::trashed_items(style, shown, search.as_deref())
                } else {
                    render::vault_items(style, shown, search.as_deref())
                }
            })
        }
        (Command::VaultFolderList { trash }, Response::VaultFolders { folders }) => {
            let shown: Vec<VaultFolder> =
                folders.into_iter().filter(|folder| folder.trashed == *trash).collect();
            printed(json, &shown, |shown| render::vault_folders(style, shown, *trash))
        }
        (Command::VaultHistory { .. }, Response::VaultHistory(history)) => {
            printed(json, &history, |history| {
                render::vault_history(
                    style,
                    history,
                    &chaveiro_platform::local_time::SystemUtcOffsets,
                )
            })
        }
        (Command::VaultKeepassSettings, Response::VaultKeepassSettings(settings)) => {
            printed(json, &settings, render::keepass_settings)
        }
        (Command::VaultAttachmentGet { output, force, .. }, Response::VaultField(field)) => {
            save_attachment(output, *force, &field)?
        }
        (Command::VaultGet { .. }, Response::VaultField(field)) if json => {
            return Ok(released_field_json(&ReleasedField::pin(field)));
        }
        (Command::VaultGet { .. }, Response::VaultField(field)) => {
            let field = ReleasedField::pin(field);
            // Standard output carries the value alone, so that it can be piped.
            if let Some(seconds) = field.seconds_remaining {
                notice(&code_lifetime_notice(seconds));
            }
            return Ok(value_line(&field));
        }
        (Command::Stop, Response::Stopping) => {
            tr!("The agent locked its keys and is stopping.\n").to_owned()
        }
        (Command::Gui, Response::WindowOpened { already }) => render::window_opened(already),
        (Command::VaultExport { unencrypted, .. }, Response::VaultExport(report)) => {
            printed(json, &report, |report| render::vault_exported(report, *unencrypted))
        }
        (Command::VaultKeepassCreate { save: false, .. }, Response::KeepassCreated(created)) => {
            let beside = name_beside_the_vaults(client);
            printed(json, &created, |created| match &beside {
                Some(name) => render::keepass_created_beside(created, name),
                None => render::keepass_created(created),
            })
        }
        (Command::VaultKeepassCreate { save: true, .. }, Response::KeepassCreated(created)) => {
            let source = NewVaultSource::Keepass {
                path: created.path.clone(),
                key_file: created.key_file.clone(),
            };
            notice(approve_new_vault_notice());
            match client.call(&Request::VaultSetup { source }) {
                Ok(Response::VaultSetUp { config_file }) => printed(json, &created, |created| {
                    render::keepass_created_and_saved(created, &config_file)
                }),
                // The database is made all the same: say so, with the lines to add by hand.
                Ok(_) => {
                    notice(&render::keepass_created(&created));
                    return Err(Failure::UnexpectedAnswer { request: "vault-setup" });
                }
                Err(error) => {
                    notice(&render::keepass_created(&created));
                    return Err(error.into());
                }
            }
        }
        (Command::VaultKeepassChangeKey { .. }, Response::KeepassKeyChanged(changed)) => {
            printed(json, &changed, |changed| {
                render::keepass_key_changed(changed, client.named_vault())
            })
        }
        _ => return Err(Failure::UnexpectedAnswer { request: request.name() }),
    };
    Ok(Zeroizing::new(text))
}

/// The items `vault list --folder` shows: those in `folder` or a folder under it, as a
/// KeePass group path names them (`Work` takes `Work/Servers`), or for an empty `folder`
/// those in none. Every item for `None`. The daemon lists them all; the filter is the
/// command's, so it works with a daemon of any version.
fn in_folder(items: Vec<VaultItem>, folder: Option<&str>) -> Vec<VaultItem> {
    let Some(wanted) = folder else { return items };
    let wanted = wanted.trim_matches('/');
    items
        .into_iter()
        .filter(|item| match item.folder.as_deref() {
            None => wanted.is_empty(),
            Some(name) => {
                !wanted.is_empty()
                    && name
                        .strip_prefix(wanted)
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
            }
        })
        .collect()
}

/// Writes the attachment the agent released, base64 in `field`, to `output`, and says so.
fn save_attachment(output: &str, force: bool, field: &VaultFieldValue) -> Result<String, Failure> {
    let content = Zeroizing::new(BASE64.decode(field.value.expose()).map_err(|error| {
        Failure::FileName(format!(
            "(attachment): expected base64 from the agent | received: {error}"
        ))
    })?);
    crate::attachment::write_private(output, &content, force).map_err(Failure::FileName)?;
    Ok(format!("{}\n", tr!("Saved {size} bytes to {path}", size = content.len(), path = output)))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};

    use chaveiro_i18n::{Language, with_language};
    use chaveiro_proto::{
        AuditChainBreak, AuditChainProblem, ControlError, DaemonStatus, ErrorCode, Problem,
        ProblemKind, SecretText, SshEnclaveAccess, SshKey, SshKeyPolicy, SshKeySource,
        TerminalAction, TerminalSecret, TerminalSubject, VaultItem, VaultItemType,
        VaultLoginChanges, VaultStatus, VaultWritten, write_response, write_terminal_ask,
    };

    use super::*;
    use crate::cli::{AutostartAction, IdentitySecret, KeyFileToAdd, UpdateAction};
    use crate::secrets_stdin::SecretsFromStdin;
    use crate::test_support::{sample_database, sample_vault};
    use chaveiro_proto::{VaultNote, VaultNoteChanges};

    /// A daemon that answers each request with the next prepared response and keeps what
    /// it was sent.
    struct ScriptedDaemon {
        answers: Cursor<Vec<u8>>,
        received: Vec<u8>,
    }

    impl ScriptedDaemon {
        fn answering(response: &Response) -> Client<Self> {
            Self::answering_each(std::slice::from_ref(response))
        }

        fn answering_each(responses: &[Response]) -> Client<Self> {
            let mut answers = Vec::new();
            for response in responses {
                write_response(&mut answers, response).unwrap();
            }
            Client::new(Self { answers: Cursor::new(answers), received: Vec::new() })
        }
    }

    /// A command as the helpers take it: `&command` for the text, [`in_json`] of it for
    /// `--json`, [`in_work`] of it for `--vault work`.
    #[derive(Clone, Copy)]
    struct Typed<'a> {
        command: &'a Command,
        json: bool,
        vault: Option<&'a str>,
    }

    impl<'a> From<&'a Command> for Typed<'a> {
        fn from(command: &'a Command) -> Self {
            Self { command, json: false, vault: None }
        }
    }

    fn in_json(command: &Command) -> Typed<'_> {
        Typed { command, json: true, vault: None }
    }

    fn in_work(command: &Command) -> Typed<'_> {
        Typed { command, json: false, vault: Some("work") }
    }

    /// Runs `command` against a daemon that gives `responses` in turn. Returns the result,
    /// what the daemon was sent and what the user was told meanwhile.
    fn converse<'a>(
        command: impl Into<Typed<'a>>,
        responses: &[Response],
    ) -> (Result<String, Failure>, String, Vec<String>) {
        let Typed { command, json, vault } = command.into();
        let mut client = ScriptedDaemon::answering_each(responses);
        client.name_vault(vault.map(str::to_owned));
        let mut notices = Vec::new();
        let result = execute(
            command,
            json,
            &mut client,
            Style::PLAIN,
            &mut |text| notices.push(text.to_owned()),
            None,
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices)
    }

    /// Like [`converse`] with a terminal offered, where each ask in `script` is answered
    /// with `typed`. Returns also the asks the terminal saw.
    fn converse_in_terminal(
        command: &Command,
        script: &[Said],
        typed: &str,
    ) -> (Result<String, Failure>, String, Vec<String>, Vec<TerminalAsk>) {
        let mut answers = Vec::new();
        for said in script {
            match said {
                Said::Response(response) => write_response(&mut answers, response).unwrap(),
                Said::Ask(ask) => write_terminal_ask(&mut answers, ask).unwrap(),
            }
        }
        let mut client =
            Client::new(ScriptedDaemon { answers: Cursor::new(answers), received: Vec::new() });
        let (mut notices, mut asked) = (Vec::new(), Vec::new());
        let mut answer = |ask: &TerminalAsk, _: DaemonGaveUp<'_>| {
            asked.push(ask.clone());
            TerminalAnswer::Secret { secret: SecretText::new(typed.to_owned()) }
        };
        // This user answers at once, so whether the daemon gave up never matters.
        let terminal = TerminalAnswerer { input_pending: &|_| false, answer: &mut answer };
        let result = execute(
            command,
            false,
            &mut client,
            Style::PLAIN,
            &mut |text| notices.push(text.to_owned()),
            Some(terminal),
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices, asked)
    }

    /// One line from a [`ScriptedDaemon`].
    enum Said {
        Response(Response),
        Ask(TerminalAsk),
    }

    fn passphrase_ask() -> TerminalAsk {
        TerminalAsk {
            ask: TerminalSecret::Passphrase,
            action: TerminalAction::Unlock,
            subject: TerminalSubject::Other,
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        }
    }

    fn keys_with_work(state: SshKeyState) -> Response {
        Response::SshKeys { keys: vec![SshKey { state, ..sample_key() }] }
    }

    fn status_with_dialog(prompter_available: bool) -> Response {
        Response::Status(Box::new(DaemonStatus { prompter_available, ..sample_status() }))
    }

    #[test]
    fn ssh_unlock_asks_in_the_terminal_when_no_dialog_can_open() {
        let unlock = Command::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) };
        let unlocked = Response::SshUnlocked {
            key: "work".into(),
            already: false,
            remaining_seconds: Some(3600),
        };
        let script = [
            Said::Response(keys_with_work(SshKeyState::Locked)),
            Said::Response(status_with_dialog(false)),
            Said::Ask(passphrase_ask()),
            Said::Response(unlocked.clone()),
        ];

        let (result, sent, notices, asked) = converse_in_terminal(&unlock, &script, "s3cret");

        assert_eq!(result.unwrap(), "Unlocked work for 1h.\n");
        assert!(
            notices.is_empty(),
            "(no dialog): expected no dialog notice | received: {notices:?}"
        );
        assert_eq!(asked, [passphrase_ask()]);
        assert!(
            sent.ends_with(
                "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"ssh-unlock\",\"key\":\"work\",\"for\":\"1h\"}\n\
                 {\"answer\":\"secret\",\"secret\":\"s3cret\"}\n"
            ),
            "received: {sent}"
        );

        // A dialog that can open is announced, and the request still offers the terminal.
        let script = [
            Said::Response(keys_with_work(SshKeyState::Locked)),
            Said::Response(status_with_dialog(true)),
            Said::Response(unlocked.clone()),
        ];
        let (_, _, notices, asked) = converse_in_terminal(&unlock, &script, "unused");
        assert_eq!(notices, ["Type the passphrase of work in the chaveiro dialog."]);
        assert!(asked.is_empty());

        // An unlocked key: no notice and no question about the dialog.
        let already =
            Response::SshUnlocked { key: "work".into(), already: true, remaining_seconds: None };
        let unlocked_state = SshKeyState::Unlocked { remaining_seconds: None };
        let script = [Said::Response(keys_with_work(unlocked_state)), Said::Response(already)];
        let (result, sent, notices, _) = converse_in_terminal(&unlock, &script, "unused");
        assert_eq!(result.unwrap(), "work was already unlocked, until it is locked.\n");
        assert!(notices.is_empty());
        assert!(!sent.contains("\"status\""), "received: {sent}");
    }

    #[test]
    fn without_a_terminal_ssh_unlock_announces_the_dialog_and_offers_nothing() {
        let unlock = Command::SshUnlock { key: "work".into(), keep_for: None };
        let unlocked =
            Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
        let (result, sent, notices) =
            converse(&unlock, &[keys_with_work(SshKeyState::Locked), unlocked]);
        assert_eq!(result.unwrap(), "Unlocked work until it is locked.\n");
        assert_eq!(notices, ["Type the passphrase of work in the chaveiro dialog."]);
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"ssh-keys\"}\n{\"version\":1,\"request\":\"ssh-unlock\",\"key\":\"work\"}\n"
        );
    }

    #[test]
    fn a_vault_unlock_in_the_terminal_announces_no_dialog() {
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let ask = TerminalAsk { ask: TerminalSecret::MasterPassword, ..passphrase_ask() };
        let script = [
            Said::Response(locked),
            Said::Response(status_with_dialog(false)),
            Said::Ask(ask.clone()),
            Said::Response(unlocked),
        ];
        let (result, _, notices, asked) =
            converse_in_terminal(&Command::VaultUnlock, &script, "open sesame");
        assert_eq!(result.unwrap(), "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n");
        assert!(notices.is_empty(), "received: {notices:?}");
        assert_eq!(asked, [ask]);
    }

    #[test]
    fn only_commands_that_may_ask_offer_the_terminal() {
        // A locked vault asks for its master password before it ends a pairing.
        let revoke = Command::BrowserRevoke { profile: "Edge".into() };
        let script = [
            Said::Response(Response::Vault(sample_vault(VaultState::Locked))),
            Said::Response(status_with_dialog(false)),
            Said::Ask(passphrase_ask()),
            Said::Response(Response::Stopping),
        ];
        let (_, _, notices, asked) = converse_in_terminal(&revoke, &script, "open sesame");
        assert_eq!(asked, [passphrase_ask()], "(browser revoke): expected the terminal asked");
        assert!(notices.is_empty(), "expected no dialog announced | received: {notices:?}");

        // A terminal handed to a command that asks nothing is not offered.
        let script = [Said::Response(Response::SshLocked { locked: 0 })];
        let (_, sent, _, _) =
            converse_in_terminal(&Command::SshLock { key: None }, &script, "unused");
        assert_eq!(sent, "{\"version\":1,\"request\":\"ssh-lock\"}\n");
    }

    fn sample_items() -> Vec<VaultItem> {
        vec![VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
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
        }]
    }

    fn sample_field(field: &str, value: &str, seconds_remaining: Option<u32>) -> Response {
        Response::VaultField(sample_field_value(field, value, seconds_remaining))
    }

    fn sample_field_value(
        field: &str,
        value: &str,
        seconds_remaining: Option<u32>,
    ) -> VaultFieldValue {
        VaultFieldValue {
            item: "GitHub".into(),
            item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            field: field.into(),
            value: SecretText::new(value.into()),
            seconds_remaining,
        }
    }

    #[test]
    fn vault_list_says_a_dialog_opens_only_for_a_locked_vault_and_prints_the_items() {
        let list = Command::VaultList {
            search: Some("git".into()),
            trash: false,
            in_notes: false,
            folder: None,
        };
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let items = Response::VaultItems { items: sample_items() };

        let (result, sent, notices) = converse(&list, &[locked, items.clone()]);
        assert_eq!(
            result.unwrap(),
            "NAME    TYPE   SUBTITLE  ID\nGitHub  login  ana       0b9c1a6e\n"
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-items\",\"search\":\"git\"}\n"
        );
        assert_eq!(notices, [unlock_notice()]);

        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let json = Command::VaultList { search: None, trash: false, in_notes: false, folder: None };
        let (result, _, notices) = converse(in_json(&json), &[unlocked, items]);
        assert_eq!(
            serde_json::from_str::<Vec<VaultItem>>(&result.unwrap()).unwrap(),
            sample_items()
        );
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn vault_list_in_notes_sends_a_search_of_its_own() {
        let list = Command::VaultList {
            search: Some("pin 90".into()),
            in_notes: true,
            trash: false,
            folder: None,
        };
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, _) =
            converse(&list, &[unlocked, Response::VaultItems { items: sample_items() }]);

        assert!(result.unwrap().contains("GitHub"));
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-search\",\"search\":\"pin 90\"}\n"),
            "(vault list --in-notes): expected a vault-search request | received: {sent}"
        );
    }

    #[test]
    fn vault_list_trash_asks_for_the_trashed_items_and_says_when_there_are_none() {
        let list = Command::VaultList { search: None, trash: true, in_notes: false, folder: None };
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, _) =
            converse(&list, &[unlocked, Response::VaultItems { items: Vec::new() }]);

        assert_eq!(result.unwrap(), "The trash is empty.\n");
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-trashed\"}\n"),
            "(vault list --trash): expected a vault-trashed request | received: {sent}"
        );
    }

    #[test]
    fn browser_list_asks_for_the_profiles_and_revoke_names_one() {
        let firefox = chaveiro_proto::BrowserProfile {
            name: "Firefox".into(),
            fingerprint: "SHA256:abc".into(),
            paired_at: 1_790_000_000,
        };
        let listed =
            || Response::BrowserProfiles { profiles: vec![firefox.clone()], verified: true };
        let (result, sent, _) = converse(&Command::BrowserList, &[listed()]);
        assert!(result.unwrap().contains("Firefox"), "(browser list): expected the profile");
        assert_eq!(sent, "{\"version\":1,\"request\":\"browser-profiles\"}\n");
        let (result, _, _) = converse(in_json(&Command::BrowserList), &[listed()]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({
                "profiles": [
                    {"name": "Firefox", "fingerprint": "SHA256:abc", "paired_at": 1_790_000_000}
                ],
                "verified": true
            })
        );

        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let revoke = Command::BrowserRevoke { profile: "firefox".into() };
        let (result, sent, notices) =
            converse(&revoke, &[locked, Response::BrowserRevoked(firefox)]);
        assert!(result.unwrap().starts_with("Revoked Firefox."));
        assert!(
            sent.ends_with(
                "{\"version\":1,\"request\":\"browser-revoke\",\"profile\":\"firefox\"}\n"
            ),
            "(browser revoke) received: {sent}"
        );
        assert_eq!(notices, [unlock_notice()]);
    }

    fn folder_listing() -> Response {
        Response::VaultFolders {
            folders: vec![
                VaultFolder { path: "Work".into(), items: 3, trashed: false },
                VaultFolder { path: "Work/Servers".into(), items: 1, trashed: false },
                VaultFolder { path: "Old".into(), items: 0, trashed: true },
            ],
        }
    }

    #[test]
    fn folder_list_asks_for_the_folders_and_shows_those_the_trash_flag_picks() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let list = |trash| Command::VaultFolderList { trash };

        let (result, sent, _) = converse(&list(false), &[unlocked.clone(), folder_listing()]);
        let text = result.unwrap();
        assert!(
            text.contains("Work/Servers") && !text.contains("Old"),
            "(vault folder list): expected the folders outside the recycle bin | received: {text}"
        );
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-folders\"}\n"),
            "(vault folder list): expected a vault-folders request | received: {sent}"
        );

        let (result, _, _) = converse(&list(true), &[unlocked.clone(), folder_listing()]);
        let text = result.unwrap();
        assert!(
            text.contains("Old") && !text.contains("Work"),
            "(vault folder list --trash): expected the recycle bin's folders | received: {text}"
        );

        let (result, _, _) = converse(in_json(&list(false)), &[unlocked, folder_listing()]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!([
                {"path": "Work", "items": 3},
                {"path": "Work/Servers", "items": 1}
            ])
        );
    }

    #[test]
    fn folder_list_in_a_locked_vault_announces_the_dialog() {
        let list = Command::VaultFolderList { trash: false };
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (result, _, notices) = converse(&list, &[locked, folder_listing()]);
        result.unwrap();
        assert_eq!(notices, [unlock_notice()]);
    }

    fn folder_written_answer(now_at: Option<&str>, deleted_for_good: bool) -> Response {
        Response::VaultFolderWritten(chaveiro_proto::VaultFolderWritten {
            folder: "Work/Servers".into(),
            now_at: now_at.map(str::to_owned),
            items: 2,
            deleted_for_good,
            items_kept: false,
            sync_problem: None,
        })
    }

    #[test]
    fn each_folder_write_sends_its_request_and_says_what_happened() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let cases = [
            (
                Command::VaultFolderRename { folder: "Work/Servers".into(), name: "Racks".into() },
                "{\"version\":1,\"request\":\"vault-folder-rename\",\"folder\":\"Work/Servers\",\
                 \"name\":\"Racks\"}\n",
                folder_written_answer(Some("Work/Racks"), false),
                "Renamed the folder Work/Servers to Work/Racks.\n",
            ),
            (
                Command::VaultFolderMove { folder: "Work/Servers".into(), into: None },
                "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Work/Servers\"}\n",
                folder_written_answer(Some("Servers"), false),
                "Moved the folder Work/Servers to Servers.\n",
            ),
            (
                Command::VaultFolderMove { folder: "Servers".into(), into: Some("Home".into()) },
                "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Servers\",\
                 \"parent\":\"Home\"}\n",
                folder_written_answer(Some("Home/Servers"), false),
                "Moved the folder Work/Servers to Home/Servers.\n",
            ),
            (
                Command::VaultFolderRemove { folder: "Work/Servers".into() },
                "{\"version\":1,\"request\":\"vault-folder-remove\",\"folder\":\"Work/Servers\"}\n",
                folder_written_answer(Some("Servers"), false),
                "Moved the folder Work/Servers and its 2 items to the recycle bin; \
                 `chaveiro vault folder restore Servers` brings it back.\n",
            ),
            (
                Command::VaultFolderRemove { folder: "Work/Servers".into() },
                "{\"version\":1,\"request\":\"vault-folder-remove\",\"folder\":\"Work/Servers\"}\n",
                folder_written_answer(None, true),
                "Deleted the folder Work/Servers and its 2 items for good; it cannot be \
                 restored.\n",
            ),
            (
                Command::VaultFolderRestore { folder: "Servers".into() },
                "{\"version\":1,\"request\":\"vault-folder-restore\",\"folder\":\"Servers\"}\n",
                folder_written_answer(Some("Work/Servers"), false),
                "Brought the folder Work/Servers back from the recycle bin; it is now \
                 Work/Servers.\n",
            ),
        ];
        for (command, request, answer, said) in cases {
            let (sent, prompts, result) = write_typing(&command, &[], &[unlocked.clone(), answer]);
            assert_eq!(result.unwrap(), said, "({command:?})");
            assert!(
                sent.ends_with(request),
                "({command:?}): expected the request {request} | received: {sent}"
            );
            assert!(prompts.is_empty(), "({command:?}): expected nothing typed | {prompts:?}");
        }
    }

    #[test]
    fn deleting_a_trashed_item_sends_its_request_and_says_it_is_gone() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let deleted = Response::VaultWritten(VaultWritten {
            item: "Mail".into(),
            item_id: "item-1".into(),
            sync_problem: None,
            deleted_for_good: true,
        });
        let delete = Command::VaultTrashDelete { item: "Mail".into() };

        let (sent, _, result) = write_typing(&delete, &[], &[unlocked, deleted]);

        let request = "{\"version\":1,\"request\":\"vault-delete\",\"item\":\"Mail\"}\n";
        assert!(sent.ends_with(request), "(request): expected vault-delete | received: {sent}");
        let printed = result.unwrap();
        assert!(printed.contains("Deleted Mail"), "(output): received: {printed}");
    }

    #[test]
    fn emptying_the_trash_sends_its_request_and_says_what_went_for_good() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let emptied = |sync_problem: Option<&str>| {
            Response::VaultTrashEmptied(chaveiro_proto::VaultTrashEmptied {
                items: 3,
                folders: 1,
                left: 0,
                sync_problem: sync_problem.map(str::to_owned),
            })
        };
        let empty = Command::VaultTrashEmpty;
        let (sent, prompts, result) = write_typing(&empty, &[], &[unlocked.clone(), emptied(None)]);
        assert_eq!(
            result.unwrap(),
            "Emptied the recycle bin: deleted 3 items and 1 folder for good; nothing can \
             restore them.\n"
        );
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-trash-empty\"}\n"),
            "(request): expected vault-trash-empty | received: {sent}"
        );
        assert!(prompts.is_empty(), "(typed): expected nothing | received: {prompts:?}");

        let (_, _, result) =
            write_typing(in_json(&empty), &[], &[unlocked.clone(), emptied(Some("offline"))]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"items": 3, "folders": 1, "sync_problem": "offline"})
        );

        // A locked vault sends nothing but the status.
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (sent, _, result) = write_typing(&empty, &[], &[locked]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(vault trash empty): expected an unlocked vault | received: locked; `chaveiro \
             vault unlock` first"
        );
        assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");

        // A database that is only read refuses before the dialog.
        let (result, sent, notices, asked) =
            converse_write(&empty, &[database(VaultState::Unlocked)]);
        assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
        assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
        assert_eq!(sent.lines().count(), 1, "received: {sent}");
    }

    fn history_answer() -> Response {
        Response::VaultHistory(chaveiro_proto::VaultHistory {
            id: "a1".into(),
            item: "GitHub".into(),
            versions: vec![chaveiro_proto::VaultHistoryVersion {
                number: 1,
                saved: None,
                differs: vec![chaveiro_proto::VaultHistoryField::Password],
            }],
        })
    }

    #[test]
    fn the_history_list_asks_for_the_item_and_prints_fields_and_never_values() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let list = Command::VaultHistory { item: "GitHub".into() };

        let (result, sent, _) = converse(&list, &[unlocked.clone(), history_answer()]);
        let text = result.unwrap();
        assert!(
            text.contains("VERSION") && text.contains("password"),
            "(vault history): expected the version and the field it differs in | received: {text}"
        );
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-history\",\"item\":\"GitHub\"}\n"),
            "(vault history): expected a vault-history request | received: {sent}"
        );

        let (result, _, _) = converse(in_json(&list), &[unlocked, history_answer()]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({
                "id": "a1",
                "item": "GitHub",
                "versions": [{"number": 1, "differs": [{"field": "password"}]}]
            })
        );
    }

    #[test]
    fn the_history_list_in_a_locked_vault_announces_the_dialog() {
        let list = Command::VaultHistory { item: "GitHub".into() };
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (result, _, notices) = converse(&list, &[locked, history_answer()]);
        result.unwrap();
        assert_eq!(notices, [unlock_notice()]);
    }

    #[test]
    fn each_history_write_sends_its_request_and_says_what_happened() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let written = |number, removed, versions| {
            Response::VaultHistoryWritten(chaveiro_proto::VaultHistoryWritten {
                item: "GitHub".into(),
                number,
                removed,
                versions,
                sync_problem: None,
            })
        };
        let cases = [
            (
                Command::VaultHistoryRestore { item: "GitHub".into(), number: 2 },
                "{\"version\":1,\"request\":\"vault-history-restore\",\"item\":\"GitHub\",\
                 \"number\":2}\n",
                written(Some(2), 0, 3),
                "Restored version 2 of GitHub. The item as it was is now version 3, so \
                 restoring that one undoes this.\n",
            ),
            (
                Command::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) },
                "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\",\
                 \"number\":1}\n",
                written(Some(1), 1, 2),
                "Deleted version 1 of GitHub for good; 2 earlier versions remain.\n",
            ),
            (
                Command::VaultHistoryRemove { item: "GitHub".into(), number: None },
                "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\"}\n",
                written(None, 3, 0),
                "Deleted the 3 earlier versions of GitHub for good.\n",
            ),
        ];
        for (command, request, answer, said) in cases {
            let (sent, prompts, result) = write_typing(&command, &[], &[unlocked.clone(), answer]);
            assert_eq!(result.unwrap(), said, "({command:?})");
            assert!(
                sent.ends_with(request),
                "({command:?}): expected the request {request} | received: {sent}"
            );
            assert!(prompts.is_empty(), "({command:?}): expected nothing typed | {prompts:?}");
        }

        // A locked vault sends nothing but the status, and a database that is only read
        // refuses before the dialog.
        let restore = Command::VaultHistoryRestore { item: "GitHub".into(), number: 1 };
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (sent, _, result) = write_typing(in_json(&restore), &[], &[locked]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(vault history restore): expected an unlocked vault | received: locked; \
             `chaveiro vault unlock` first"
        );
        assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");
        let (result, sent, notices, asked) =
            converse_write(in_json(&restore), &[database(VaultState::Unlocked)]);
        assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
        assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
        assert_eq!(sent.lines().count(), 1, "received: {sent}");
    }

    #[test]
    fn a_folder_write_in_json_prints_the_answer_and_a_locked_vault_sends_nothing() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let remove = Command::VaultFolderRemove { folder: "Work/Servers".into() };
        let (_, _, result) = write_typing(
            in_json(&remove),
            &[],
            &[unlocked, folder_written_answer(Some("Servers"), false)],
        );
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            printed,
            serde_json::json!({"folder": "Work/Servers", "now_at": "Servers", "items": 2})
        );

        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (sent, _, result) = write_typing(in_json(&remove), &[], &[locked]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(vault folder remove): expected an unlocked vault | received: locked; `chaveiro \
             vault unlock` first"
        );
        assert_eq!(sent.lines().count(), 1, "(locked): expected only the status asked: {sent}");
    }

    #[test]
    fn a_write_answered_with_another_kind_of_answer_names_its_request() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let remove = Command::VaultFolderRemove { folder: "Work".into() };
        let (_, _, result) = write_typing(&remove, &[], &[unlocked, Response::Stopping]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(control response): expected the answer to \"vault-folder-remove\" | received: an \
             answer of another kind"
        );
    }

    #[test]
    fn a_folder_write_to_a_database_that_is_not_written_to_asks_nothing() {
        let rename = Command::VaultFolderRename { folder: "Work".into(), name: "Office".into() };
        let (result, sent, notices, asked) =
            converse_write(&rename, &[database(VaultState::Unlocked)]);
        assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO);
        assert!(notices.is_empty() && asked.is_empty(), "received: {notices:?} {asked:?}");
        assert_eq!(sent.lines().count(), 1, "received: {sent}");
    }

    #[test]
    fn vault_get_prints_the_value_alone_and_the_rest_on_the_side() {
        let get = |field: &str| Command::VaultGet {
            item: "GitHub".into(),
            field: field.into(),
            copy: false,
            show: false,
            previous: None,
        };
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices) = converse(
            &get("password"),
            &[unlocked.clone(), sample_field("password", "hunter2", None)],
        );
        assert_eq!(result.unwrap(), "hunter2\n");
        assert!(
            sent.ends_with(
                "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"password\"}\n"
            ),
            "received: {sent}"
        );
        assert!(notices.is_empty(), "received: {notices:?}");

        let code = sample_field("totp", "492039", Some(17));
        let (result, _, notices) = converse(&get("totp"), &[unlocked.clone(), code.clone()]);
        assert_eq!(result.unwrap(), "492039\n");
        assert_eq!(notices, ["The code is good for 17 more seconds."]);

        let (result, _, notices) = converse(in_json(&get("totp")), &[unlocked, code]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(printed["value"], "492039");
        assert_eq!(printed["seconds_remaining"], 17);
        assert!(
            notices.is_empty(),
            "(--json): expected everything on stdout | received: {notices:?}"
        );

        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (_, _, notices) =
            converse(&get("password"), &[locked, sample_field("password", "x", None)]);
        assert_eq!(notices, [unlock_notice()]);
    }

    /// Records the regions a secret buffer asks to pin and unpin, standing in for the
    /// platform's `mlock`/`VirtualLock`. Whether an unpinned region was wiped first is kept too.
    struct RecordingMemoryGuard {
        calls: std::sync::Mutex<Vec<(&'static str, usize, bool)>>,
    }

    impl chaveiro_core::secret::MemoryGuard for RecordingMemoryGuard {
        fn lock(&self, region: &[u8]) {
            self.calls.lock().unwrap().push(("lock", region.len(), false));
        }

        fn unlock(&self, region: &[u8]) {
            let wiped = region.iter().all(|byte| *byte == 0);
            self.calls.lock().unwrap().push(("unlock", region.len(), wiped));
        }
    }

    static RECORDING_MEMORY_GUARD: RecordingMemoryGuard =
        RecordingMemoryGuard { calls: std::sync::Mutex::new(Vec::new()) };

    #[test]
    fn a_released_field_is_pinned_while_held_and_wiped_before_it_is_unpinned() {
        // The guard is process-wide; the value has a length no other test uses, so only its
        // own calls are looked at.
        const LENGTH: usize = 4111;
        let registered = chaveiro_core::secret::set_memory_guard(&RECORDING_MEMORY_GUARD);
        assert!(registered, "(memory guard): expected this test to register the only one");
        let value = "s".repeat(LENGTH);

        let released = ReleasedField::pin(sample_field_value("password", &value, None));
        let calls_of_value = || -> Vec<(&str, usize, bool)> {
            let calls = RECORDING_MEMORY_GUARD.calls.lock().unwrap();
            calls.iter().copied().filter(|(_, length, _)| *length == LENGTH).collect()
        };
        assert_eq!(
            calls_of_value(),
            [("lock", LENGTH, false)],
            "(released field): expected its value pinned while it is held"
        );
        assert_eq!(released.value(), value);

        drop(released);
        assert_eq!(
            calls_of_value(),
            [("lock", LENGTH, false), ("unlock", LENGTH, true)],
            "(released field): expected its value wiped, then unpinned, when dropped"
        );
    }

    #[test]
    fn a_released_field_prints_the_same_json_as_the_agent_sent() {
        for (value, seconds) in [("hunter2", None), ("49\"20\\39\u{e9}", Some(17))] {
            let received = sample_field_value("totp", value, seconds);
            let sent = serde_json::to_value(&received).unwrap();
            let printed = serde_json::to_value(ReleasedField::pin(received)).unwrap();
            assert_eq!(
                printed, sent,
                "({value:?}): expected the agent's JSON | received: {printed}"
            );
        }
    }

    /// The JSON `vault get --json` prints is built in one buffer that never grows, so no
    /// reallocation leaves an unwiped copy; `to_string_pretty` grew its buffer as it went.
    /// The worst cases for the bound: every byte escaped six-fold, and every field present.
    #[test]
    fn the_printed_json_fits_the_buffer_reserved_for_it_whatever_it_escapes() {
        let control = "\u{1}".repeat(700);
        let mixed = format!("\"\\\u{1f}\u{e9}{}", "\u{7}".repeat(50));
        for (value, seconds) in [
            ("", None),
            ("hunter2", Some(0)),
            (control.as_str(), Some(u32::MAX)),
            (mixed.as_str(), Some(u32::MAX)),
        ] {
            let mut received = sample_field_value("totp", value, seconds);
            received.item = control.clone();
            received.item_id = mixed.clone();
            received.field = control.clone();
            let field = ReleasedField::pin(received);

            let printed = released_field_json(&field);

            assert_eq!(
                printed.as_str(),
                pretty_json(&field),
                "({value:?}): expected the same text as to_string_pretty and a newline"
            );
        }
    }

    #[test]
    fn a_write_past_the_reserved_capacity_is_refused_and_the_buffer_does_not_move() {
        let mut buffer = Vec::with_capacity(8);
        let capacity = buffer.capacity();
        let start = buffer.as_ptr();

        WithinCapacity(&mut buffer).write_all(b"1234").unwrap();
        let refused = WithinCapacity(&mut buffer).write_all(b"56789");

        assert_eq!(
            refused.map_err(|error| error.kind()),
            Err(io::ErrorKind::WriteZero),
            "(write past the capacity): expected it refused"
        );
        assert_eq!(buffer, b"1234", "(buffer): expected only the write that fit");
        assert_eq!(buffer.capacity(), capacity, "(capacity): expected it unchanged");
        assert_eq!(buffer.as_ptr(), start, "(buffer): expected it not reallocated");
    }

    fn vault_get_of(field: &str, copy: bool, show: bool) -> Command {
        Command::VaultGet { item: "GitHub".into(), field: field.into(), copy, show, previous: None }
    }

    #[test]
    fn only_the_documented_plain_fields_are_plain_whatever_their_case() {
        for plain in ["username", "uri", "public-key", "fingerprint", "Username", "URI"] {
            assert!(is_plain_field(plain), "({plain:?}): expected a plain field");
        }
        for secret in ["password", "totp", "notes", "card-number", "pin", "Recovery code", ""] {
            assert!(!is_plain_field(secret), "({secret:?}): expected a secret field");
        }
    }

    #[test]
    fn a_secret_is_not_printed_on_a_terminal_without_show() {
        for field in ["password", "totp", "notes", "Recovery code"] {
            let refused = refuse_a_secret_on_a_terminal(&vault_get_of(field, false, false), true)
                .unwrap_err();
            let message = refused.to_string();
            assert!(
                message.contains("--show") && message.contains("--copy") && message.contains(field),
                "({field}): expected a refusal naming --show, --copy and the field | received: {message}"
            );
        }
        // The same goes for the JSON form, which holds the value.
        assert!(refuse_a_secret_on_a_terminal(&vault_get_as_json(), true).is_err());
    }

    /// The command of `vault get GitHub --json`.
    fn vault_get_as_json() -> Command {
        let arguments = ["vault", "get", "GitHub", "--json"];
        let invocation = crate::cli::parse_invocation(arguments.map(Into::into)).unwrap();
        assert!(invocation.json, "({arguments:?}): expected --json");
        invocation.command
    }

    #[test]
    fn a_secret_prints_when_shown_copied_or_not_on_a_terminal() {
        let allowed =
            |command: Command, terminal| refuse_a_secret_on_a_terminal(&command, terminal).is_ok();
        assert!(allowed(vault_get_of("password", false, true), true), "--show");
        assert!(allowed(vault_get_of("password", true, false), true), "--copy");
        assert!(allowed(vault_get_of("password", false, false), false), "a pipe");
        assert!(allowed(vault_get_as_json(), false), "a pipe, --json");
    }

    #[test]
    fn a_plain_field_prints_on_a_terminal_as_before() {
        for field in ["username", "uri", "public-key", "fingerprint"] {
            assert!(
                refuse_a_secret_on_a_terminal(&vault_get_of(field, false, false), true).is_ok(),
                "({field}): expected it to print on a terminal"
            );
        }
    }

    #[test]
    fn other_commands_are_never_refused_for_a_terminal() {
        assert!(refuse_a_secret_on_a_terminal(&Command::VaultUnlock, true).is_ok());
        assert!(
            refuse_a_secret_on_a_terminal(
                &Command::VaultList { search: None, trash: false, in_notes: false, folder: None },
                true
            )
            .is_ok()
        );
    }

    /// A field to copy, as the tests compare it: its name, its value and how many seconds
    /// the clipboard keeps it.
    type FetchedForCopy = (String, String, Option<u64>);

    /// Runs `fetch_field_to_copy` against `responses`. Returns the result, what the daemon was
    /// sent and the notices.
    fn fetch_for_copy(
        command: &Command,
        responses: &[Response],
    ) -> (Result<FetchedForCopy, Failure>, String, Vec<String>) {
        let mut client = ScriptedDaemon::answering_each(responses);
        let mut notices = Vec::new();
        let result = fetch_field_to_copy(
            command,
            &mut client,
            &mut |text| notices.push(text.to_owned()),
            None,
        )
        .map(|fetched| {
            (
                fetched.field.field.clone(),
                fetched.field.value().to_owned(),
                fetched.keep_for_seconds,
            )
        });
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices)
    }

    #[test]
    fn a_field_to_copy_comes_with_the_time_the_agent_keeps_it_on_the_clipboard() {
        let vault =
            VaultStatus { clipboard_clear_seconds: Some(45), ..sample_vault(VaultState::Unlocked) };
        let (result, sent, notices) = fetch_for_copy(
            &vault_get_of("password", true, false),
            &[Response::Vault(vault), sample_field("password", "hunter2", None)],
        );
        assert_eq!(result.unwrap(), ("password".to_owned(), "hunter2".to_owned(), Some(45)));
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n\
             {\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"password\"}\n"
        );
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn a_field_to_copy_announces_the_dialog_of_a_locked_vault_and_how_long_a_code_lasts() {
        let (result, _, notices) = fetch_for_copy(
            &vault_get_of("totp", true, false),
            &[
                Response::Vault(sample_vault(VaultState::Locked)),
                sample_field("totp", "492039", Some(17)),
            ],
        );
        assert_eq!(result.unwrap(), ("totp".to_owned(), "492039".to_owned(), None));
        assert_eq!(notices, [unlock_notice(), "The code is good for 17 more seconds."]);
    }

    #[test]
    fn a_refused_field_to_copy_is_the_agents_refusal() {
        let refusal = ControlError::new(ErrorCode::Failed, "(vault get): expected approval");
        let (result, _, _) = fetch_for_copy(
            &vault_get_of("password", true, false),
            &[Response::Vault(sample_vault(VaultState::Unlocked)), Response::Error(refusal)],
        );
        assert_eq!(result.unwrap_err().to_string(), "(vault get): expected approval");
    }

    #[test]
    fn only_vault_get_with_copy_is_fetched_to_copy() {
        for command in [vault_get_of("password", false, false), Command::VaultUnlock] {
            let (result, sent, _) = fetch_for_copy(&command, &[]);
            assert!(
                matches!(result, Err(Failure::NotForTheDaemon)) && sent.is_empty(),
                "({command:?}): expected it refused before anything is sent | received: {sent}"
            );
        }
        // And `execute` leaves a copy to it.
        let (result, sent, _) = converse(&vault_get_of("password", true, false), &[]);
        assert!(matches!(result, Err(Failure::NotForTheDaemon)) && sent.is_empty());
    }

    #[test]
    fn a_value_line_is_the_value_and_one_newline() {
        let field = ReleasedField::pin(sample_field_value("notes", "two\nlines", None));
        let line = value_line(&field);
        assert_eq!(line.as_str(), "two\nlines\n");
        assert_eq!(line.capacity(), line.len(), "(value line): expected no room to grow into");
    }

    #[test]
    fn a_request_an_older_agent_does_not_know_says_to_restart_it() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let unknown = Response::Error(ControlError::new(
            ErrorCode::UnknownRequest,
            "(control request): expected one of status | stop | received: \"vault-items\"",
        ));
        let list = Command::VaultList { search: None, trash: false, in_notes: false, folder: None };

        let (result, _, _) = converse(&list, &[unlocked, unknown]);

        assert_eq!(
            result.unwrap_err().to_string(),
            "(control request): expected one of status | stop | received: \"vault-items\"\n\
             The agent is older than this chaveiro. Restart it to use this command: \
             `chaveiro stop`, then start `chaveiro-agent` again."
        );
    }

    /// A key reader that hands out a fixed key and counts how often it was asked.
    struct FixedApiKeyReader {
        reads: usize,
    }

    impl FixedApiKeyReader {
        const CLIENT_ID: &str = "user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f";
        const CLIENT_SECRET: &str = "readerSecret0123456789";

        fn read(&mut self) -> Result<ApiKeyInput, String> {
            self.reads += 1;
            Ok(ApiKeyInput {
                client_id: SecretText::new(Self::CLIENT_ID.to_owned()),
                client_secret: SecretText::new(Self::CLIENT_SECRET.to_owned()),
            })
        }
    }

    /// Runs `vault login --api-key` against `responses`, with no terminal offered.
    /// Returns the result, what the daemon was sent, the notices and the key reads.
    fn converse_api_key_login(
        responses: &[Response],
    ) -> (Result<String, Failure>, String, Vec<String>, usize) {
        let mut client = ScriptedDaemon::answering_each(responses);
        let mut reader = FixedApiKeyReader { reads: 0 };
        let mut notices = Vec::new();
        let result = login_with_api_key(
            &mut client,
            false,
            &mut || reader.read(),
            &mut |text| notices.push(text.to_owned()),
            None,
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices, reader.reads)
    }

    fn quick_unlock_held(enabled: bool, unavailable: Option<&str>) -> VaultQuickUnlock {
        VaultQuickUnlock {
            enabled,
            unusable: None,
            unavailable: unavailable.map(str::to_owned),
            expires_in_seconds: enabled.then_some(13 * 86_400),
            needs_password_first: false,
            max_age_seconds: 14 * 86_400,
            login_password: false,
            key_login_password: None,
            warning: vec!["Your Windows PIN also unlocks the vault.".into()],
        }
    }

    /// Runs `vault quick-unlock enable` against `responses`, answering the terminal's
    /// question with `yes`. Returns also the lines sent and how often it was asked.
    fn converse_quick_unlock_enable(
        responses: &[Response],
        yes: bool,
    ) -> (Result<String, Failure>, String, Vec<String>, usize) {
        // The command asks for the vault's status first, to refuse a source without quick
        // unlock before it asks the user anything.
        let mut script = vec![Response::Vault(sample_vault(VaultState::Unlocked))];
        script.extend_from_slice(responses);
        let mut client = ScriptedDaemon::answering_each(&script);
        let (mut notices, mut asked) = (Vec::new(), 0);
        let result = enable_quick_unlock(
            &mut client,
            &mut |_| {
                asked += 1;
                Ok(yes)
            },
            &mut |text| notices.push(text.to_owned()),
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices, asked)
    }

    #[test]
    fn turning_quick_unlock_on_asks_here_first_then_the_dialog() {
        let (result, sent, notices, asked) = converse_quick_unlock_enable(
            &[
                Response::VaultQuickUnlock(quick_unlock_held(false, None)),
                Response::VaultQuickUnlock(quick_unlock_held(true, None)),
            ],
            true,
        );
        assert_eq!(asked, 1);
        assert_eq!(notices, [quick_unlock_notice()]);
        assert!(
            sent.contains("vault-quick-unlock-status")
                && sent.contains("vault-quick-unlock-enable")
        );
        assert_eq!(
            result.unwrap(),
            format!(
                "Quick unlock is on: the vault unlocks with {}. It turns off in 13d; turn it on \
                 again with the master password.\n",
                chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
            )
        );
    }

    #[test]
    fn a_no_here_or_no_windows_hello_sends_nothing_more() {
        let (result, sent, _, _) = converse_quick_unlock_enable(
            &[Response::VaultQuickUnlock(quick_unlock_held(false, None))],
            false,
        );
        assert!(matches!(result, Err(Failure::QuickUnlockNotAsked(_))), "received: {result:?}");
        assert!(!sent.contains("vault-quick-unlock-enable"), "(said no): expected no enable sent");

        let (result, sent, _, asked) = converse_quick_unlock_enable(
            &[Response::VaultQuickUnlock(quick_unlock_held(
                false,
                Some("not supported on this system yet"),
            ))],
            true,
        );
        let message = result.unwrap_err().to_string();
        assert_eq!(
            message,
            format!(
                "(quick unlock): expected {} ready to use | received: not supported on this system \
                 yet",
                chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
            )
        );
        assert_eq!(asked, 0, "(unavailable): expected no question");
        assert!(!sent.contains("vault-quick-unlock-enable"));
    }

    #[test]
    fn quick_unlock_status_and_disable_render_what_the_agent_holds() {
        let status = Command::VaultQuickUnlock(QuickUnlockAction::Status);
        let (result, _, _) =
            converse(&status, &[Response::VaultQuickUnlock(quick_unlock_held(true, None))]);
        let text = result.unwrap();
        assert!(
            text.contains("state     on")
                && text.contains("expires   in 13d; then it is off until turned on"),
            "received: {text}"
        );
        let (result, sent, _) = converse(
            &Command::VaultQuickUnlock(QuickUnlockAction::Disable),
            &[Response::VaultQuickUnlock(quick_unlock_held(false, None))],
        );
        assert!(sent.contains("vault-quick-unlock-disable"));
        assert_eq!(
            result.unwrap(),
            format!(
                "Quick unlock is off and its {} key is deleted.\n",
                chaveiro_core::quick_unlock::Mechanism::of_this_system().name()
            )
        );
    }

    #[test]
    fn quick_unlock_status_shows_the_login_password_only_where_it_is_a_choice() {
        let status = Command::VaultQuickUnlock(QuickUnlockAction::Status);
        let shown = |login_password: bool, key_login_password: Option<bool>| {
            let held = VaultQuickUnlock {
                login_password,
                key_login_password,
                ..quick_unlock_held(true, None)
            };
            converse(&status, &[Response::VaultQuickUnlock(held)]).0.unwrap()
        };
        let plain = shown(false, None);
        assert!(
            !plain.contains("login password"),
            "(a system with no such choice): expected no row | received: {plain}"
        );
        let fingerprints = shown(false, Some(false));
        assert!(
            fingerprints.contains("login password  off: fingerprints only"),
            "(touch id, default): expected the row saying off | received: {fingerprints}"
        );
        let both = shown(true, Some(true));
        assert!(
            both.contains("login password  on: the Mac's login password also unlocks the vault"),
            "(touch id, on): expected the row saying on | received: {both}"
        );
        let stale = shown(true, Some(false));
        assert!(
            stale.contains("set to on, but the key held is off; turn quick unlock on again"),
            "(setting changed, key not): expected the hint | received: {stale}"
        );
        let looser = shown(false, Some(true));
        assert!(
            looser.contains("set to off, but the key held is on; turn quick unlock on again"),
            "(setting turned off, key still takes it): expected the hint | received: {looser}"
        );
    }

    #[test]
    fn an_api_key_login_reads_the_key_only_when_a_login_is_due() {
        let held = Response::Vault(sample_vault(VaultState::Unlocked));
        let (result, sent, notices, reads) = converse_api_key_login(&[held]);
        assert_eq!(reads, 0, "(key reads): expected none while the session holds");
        assert!(result.unwrap().starts_with("Already logged in"));
        assert!(notices.is_empty());
        assert_eq!(sent.lines().count(), 1, "sent: {sent}");

        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let logged_in = Response::Vault(sample_vault(VaultState::Unlocked));
        let (result, sent, notices, reads) = converse_api_key_login(&[logged_out, logged_in]);
        assert_eq!(reads, 1);
        assert!(result.is_ok(), "{result:?}");
        // Without a terminal the dialog asks, and the user is told where to look.
        assert_eq!(notices, [api_key_login_notice()]);
        let request = sent.lines().nth(1).unwrap();
        assert!(request.contains("\"vault-login-api-key\""), "sent: {request}");
        assert!(request.contains(FixedApiKeyReader::CLIENT_SECRET), "the key goes to the agent");
    }

    #[test]
    fn an_api_key_login_against_an_older_agent_says_to_restart_it_and_a_bad_read_stops_it() {
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let unknown = Response::Error(ControlError::new(
            ErrorCode::UnknownRequest,
            "(control request): expected one of status | stop | received: \"vault-login-api-key\"",
        ));
        let (result, _, _, _) = converse_api_key_login(&[logged_out.clone(), unknown]);
        let message = result.unwrap_err().to_string();
        assert!(message.ends_with("then start `chaveiro-agent` again."), "{message}");
        assert!(!message.contains(FixedApiKeyReader::CLIENT_SECRET));

        let mut client = ScriptedDaemon::answering(&logged_out);
        let failed = login_with_api_key(
            &mut client,
            false,
            &mut || Err("(client_id): expected it typed | received: end of input".to_owned()),
            &mut |_| {},
            None,
        )
        .unwrap_err();
        assert_eq!(failed.to_string(), "(client_id): expected it typed | received: end of input");
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert!(
            !sent.contains("vault-login-api-key"),
            "(sent): expected no login | received: {sent}"
        );
    }

    fn database(state: VaultState) -> Response {
        Response::Vault(sample_database(state))
    }

    const NOT_WRITTEN_TO: &str = "(vault ~/work.kdbx): expected a vault chaveiro changes to \
         write to it | received: a KeePass database file";

    const NOT_LOGGED_IN_TO: &str = "(vault ~/work.kdbx): expected a vault with an account on a \
         server to log in | received: a KeePass database file";

    #[test]
    fn a_database_is_written_to_by_nobody_and_no_secret_is_typed_for_it() {
        let remove = Command::VaultRm { item: "Mail".into() };
        let restore = Command::VaultRestore { item: "Mail".into() };
        for state in [VaultState::Unlocked, VaultState::Locked] {
            for command in [add_mail(PasswordSource::Prompt), remove.clone(), restore.clone()] {
                let (result, sent, notices, asked) = converse_write(&command, &[database(state)]);
                let failure = result.unwrap_err();
                assert!(matches!(failure, Failure::NotForThisVault(_)), "received: {failure:?}");
                assert_eq!(failure.to_string(), NOT_WRITTEN_TO, "({command:?}, {state:?})");
                assert!(
                    asked.is_empty() && notices.is_empty(),
                    "(write to a database): expected nothing asked or announced | received: \
                     {asked:?}, {notices:?}"
                );
                assert_eq!(
                    sent.lines().count(),
                    1,
                    "(write to a database): expected only the status asked | received: {sent}"
                );
            }
        }
    }

    #[test]
    fn a_key_is_not_made_or_imported_in_a_database_and_no_passphrase_is_typed() {
        let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();
        for command in [new, import("id_ed25519", None)] {
            let (result, sent, notices, prompts) =
                converse_new_key(&command, &[database(VaultState::Unlocked)], "unused");
            assert_eq!(result.unwrap_err().to_string(), NOT_WRITTEN_TO, "({command:?})");
            assert!(
                prompts.is_empty() && notices.is_empty(),
                "(key in a database): expected no prompt or notice | received: {prompts:?}, \
                 {notices:?}"
            );
            assert_eq!(sent.lines().count(), 1, "(key in a database): received: {sent}");
        }
    }

    #[test]
    fn a_database_has_no_login_and_the_api_key_is_never_read_for_it() {
        for state in [VaultState::LoggedOut, VaultState::Locked] {
            let login = Command::VaultLogin { email: None, accept_kdf_change: false };
            let (result, sent, _) = converse(&login, &[database(state)]);
            assert_eq!(result.unwrap_err().to_string(), NOT_LOGGED_IN_TO, "({state:?})");
            assert_eq!(sent.lines().count(), 1, "(login to a database): received: {sent}");

            let (result, sent, notices, reads) = converse_api_key_login(&[database(state)]);
            assert_eq!(result.unwrap_err().to_string(), NOT_LOGGED_IN_TO, "({state:?})");
            assert_eq!(reads, 0, "(API key for a database): expected no read");
            assert!(notices.is_empty());
            assert_eq!(sent.lines().count(), 1, "(API key login to a database): {sent}");
        }
    }

    #[test]
    fn a_database_that_cannot_be_read_is_unavailable_and_unlock_says_why_without_asking() {
        let (result, sent, notices) =
            converse(&Command::VaultUnlock, &[database(VaultState::LoggedOut)]);
        let failure = result.unwrap_err();
        assert!(matches!(failure, Failure::VaultNotReady(_)), "received: {failure:?}");
        assert_eq!(
            failure.to_string(),
            "(vault ~/work.kdbx): expected the database to be readable | received: the file \
             does not exist"
        );
        assert!(notices.is_empty(), "(unlock): expected no dialog notice | received: {notices:?}");
        assert_eq!(sent.lines().count(), 1, "(unlock): expected only the status | {sent}");

        let (result, _, _) = converse(&Command::VaultStatus, &[database(VaultState::LoggedOut)]);
        let text = result.unwrap();
        assert!(
            text.contains("state     unavailable")
                && text.contains("why       the file does not exist"),
            "(vault status of a missing file): expected unavailable and why | received: {text}"
        );
    }

    #[test]
    fn a_database_without_quick_unlock_is_refused_before_the_question_at_the_terminal() {
        let mut client = ScriptedDaemon::answering(&database(VaultState::Unlocked));
        let mut asked = 0;
        let result = enable_quick_unlock(
            &mut client,
            &mut |_| {
                asked += 1;
                Ok(true)
            },
            &mut |_| {},
        );
        let failure = result.unwrap_err();
        assert!(matches!(failure, Failure::NotForThisVault(_)), "received: {failure:?}");
        assert_eq!(
            failure.to_string(),
            "(vault ~/work.kdbx): expected a vault that seals its key under a system credential \
             to turn quick unlock on | received: a KeePass database file"
        );
        assert_eq!(asked, 0, "(quick unlock on a database): expected no question");
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert!(!sent.contains("vault-quick-unlock"), "(sent): expected only the status: {sent}");
    }

    #[test]
    fn the_daemons_refusal_of_a_sync_or_a_logout_reaches_the_user_unmangled() {
        let message = "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync | \
                       received: a KeePass database file";
        let refused = Response::Error(
            ControlError::new(ErrorCode::NotAllowed, message).with_reason("unsupported-by-vault"),
        );
        for command in [Command::VaultSync, Command::VaultLogout] {
            let (result, _, _) = converse(&command, std::slice::from_ref(&refused));
            let failure = result.unwrap_err();
            assert!(matches!(failure, Failure::Call(CallError::Refused(_))), "{failure:?}");
            assert_eq!(failure.to_string(), message, "({command:?})");
        }
    }

    /// An agent of version `agent` whose last WSL listener, in the distribution Ubuntu,
    /// reported `listener` and stands to it as `compatibility`: the daemon's answer to
    /// `chaveiro status`.
    fn fake_agent_with_wsl_listener(
        agent: &str,
        listener: Option<&str>,
        compatibility: chaveiro_proto::WslCompatibility,
    ) -> Response {
        Response::Status(Box::new(DaemonStatus {
            version: agent.into(),
            wsl_listeners: vec![chaveiro_proto::WslListener {
                distribution: Some("Ubuntu".into()),
                version: listener.map(str::to_owned),
                compatibility,
            }],
            ..sample_status()
        }))
    }

    /// A refusal for its origin of a signature asked from `origin` with the key `work`.
    fn refused_record(time: SystemTime, origin: &str) -> AuditRecord {
        serde_json::from_value(serde_json::json!({
            "time": chaveiro_core::timestamp::rfc3339_utc(time),
            "action": "sign",
            "outcome": "refused",
            "reason": "origin-not-allowed",
            "subject": "work",
            "origin": origin,
        }))
        .unwrap()
    }

    #[test]
    fn only_recent_origin_refusals_from_wsl_count() {
        let now = SystemTime::now();
        let old = now - WSL_REFUSAL_WINDOW - Duration::from_secs(60);
        let found = |record| refused_from_wsl(&[record], now);

        assert_eq!(found(refused_record(now, "wsl:Ubuntu")), ["work"]);
        assert_eq!(found(refused_record(now, "wsl")), ["work"]);
        assert!(found(refused_record(now, "container")).is_empty(), "(container)");
        assert!(found(refused_record(old, "wsl")).is_empty(), "(a day old)");
    }

    #[test]
    fn status_says_which_key_refused_wsl_and_how_to_allow_it() {
        let status = Response::Status(Box::new(DaemonStatus {
            wsl_endpoint: Some(r"\\.\pipe\chaveiro-wsl".into()),
            ..sample_status()
        }));
        let tail =
            Response::AuditTail { records: vec![refused_record(SystemTime::now(), "wsl:Ubuntu")] };
        let (result, _, _) = converse(&Command::Status, &[status, tail]);
        let text = result.unwrap();
        assert!(
            text.contains("do not allow it: work.") && text.contains(r#"["local", "wsl"]"#),
            "(status): expected the refusal and the setting | received:\n{text}"
        );
    }

    fn status_text_of(response: Response) -> String {
        let (result, _, _) = converse(&Command::Status, &[response]);
        result.unwrap()
    }

    #[test]
    fn status_warns_of_a_listener_one_release_from_the_agent_and_says_it_works() {
        use chaveiro_proto::WslCompatibility::Compatible;
        let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", Some("0.5.0"), Compatible));
        assert!(
            text.contains(
                "  listener  WSL \u{b7} Ubuntu runs chaveiro-wsl 0.5.0, the agent is 0.4.2: within one release, so it \
                 still works; update the older one\n"
            ),
            "(status, listener 0.5.0 against agent 0.4.2): expected a warning row | received:\n{text}"
        );
    }

    #[test]
    fn status_names_both_versions_of_a_listener_the_agent_refuses() {
        use chaveiro_proto::WslCompatibility::Refused;
        let text = status_text_of(fake_agent_with_wsl_listener("0.6.0", Some("0.4.1"), Refused));
        assert!(
            text.contains(
                "runs chaveiro-wsl 0.4.1, the agent is 0.6.0: more than one release apart"
            ) && text
                .contains("its connections are refused; run `chaveiro wsl install` to update it\n"),
            "(status, listener 0.4.1 against agent 0.6.0): expected the refusal with both versions | received:\n{text}"
        );
        // The agent is the older one: it is the one to update.
        let text = status_text_of(fake_agent_with_wsl_listener("0.4.1", Some("0.6.0"), Refused));
        assert!(text.contains("update chaveiro-agent on Windows\n"), "received:\n{text}");
    }

    #[test]
    fn status_does_not_warn_of_a_listener_of_the_same_version() {
        use chaveiro_proto::WslCompatibility::Same;
        let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", Some("0.4.2"), Same));
        assert!(!text.contains("listener"), "(same version): expected no row | received:\n{text}");
        let none = status_text_of(Response::Status(Box::new(sample_status())));
        assert!(
            !none.contains("listener"),
            "(no listener yet): expected no row | received:\n{none}"
        );
    }

    #[test]
    fn status_says_that_a_listener_without_a_version_is_from_before_the_check() {
        use chaveiro_proto::WslCompatibility::Unknown;
        let text = status_text_of(fake_agent_with_wsl_listener("0.4.2", None, Unknown));
        assert!(
            text.contains("runs a chaveiro-wsl that reports no version, the agent is 0.4.2"),
            "received:\n{text}"
        );
    }

    #[test]
    fn status_says_that_a_version_it_cannot_read_is_not_a_missing_one() {
        use chaveiro_proto::WslCompatibility::Unknown;
        for unreadable in ["soon", "0.4"] {
            let text =
                status_text_of(fake_agent_with_wsl_listener("0.4.2", Some(unreadable), Unknown));
            assert!(
                text.contains(&format!("reports the version {unreadable}, which cannot be read")),
                "(listener version {unreadable:?}): expected it named as unreadable | received:\n{text}"
            );
            assert!(!text.contains("reports no version"), "received:\n{text}");
        }
    }

    #[test]
    fn status_json_carries_each_listener_with_its_version_and_compatibility() {
        use chaveiro_proto::WslCompatibility::{Compatible, Refused};
        for (listener, compatibility, word) in
            [("0.5.0", Compatible, "compatible"), ("0.2.0", Refused, "refused")]
        {
            let response = fake_agent_with_wsl_listener("0.4.2", Some(listener), compatibility);
            let (result, _, _) = converse(in_json(&Command::Status), &[response]);
            let json: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
            assert_eq!(
                json["wsl_listeners"],
                serde_json::json!([{
                    "distribution": "Ubuntu",
                    "version": listener,
                    "compatibility": word,
                }]),
                "(status --json, listener {listener} against agent 0.4.2)"
            );
            assert_eq!(json["version"], "0.4.2");
        }
        // An agent that has seen no listener leaves the field out, like one from before it.
        let (result, _, _) =
            converse(in_json(&Command::Status), &[Response::Status(Box::new(sample_status()))]);
        let json: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert!(json.get("wsl_listeners").is_none(), "received: {json}");
    }

    #[test]
    fn no_keys_from_an_unreadable_database_does_not_offer_a_login() {
        let unavailable = Response::Status(Box::new(DaemonStatus {
            vault: Some(sample_database(VaultState::LoggedOut)),
            ..sample_status()
        }));
        let (result, _, _) = converse(
            &Command::SshKeys { format: KeysFormat::Table },
            &[Response::SshKeys { keys: Vec::new() }, unavailable],
        );
        let text = result.unwrap();
        assert!(
            text.contains("the vault is unavailable") && !text.contains("vault login"),
            "(ssh keys, database missing): expected no login hint | received: {text}"
        );
    }

    #[test]
    fn vault_unlock_tells_the_user_where_to_type_and_then_what_happened() {
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices) =
            converse(&Command::VaultUnlock, &[locked.clone(), unlocked.clone()]);
        assert_eq!(result.unwrap(), "Vault unlocked: ana@example.com, 2 SSH keys at hand.\n");
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-unlock\"}\n"
        );
        assert_eq!(notices, [unlock_notice()]);

        // An unlocked vault opens no dialog: nothing more is asked of the daemon.
        let (result, sent, notices) = converse(&Command::VaultUnlock, &[unlocked]);
        assert_eq!(result.unwrap(), "The vault is already unlocked.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
        assert!(notices.is_empty(), "received: {notices:?}");

        // A refusal after the dialog is the failure.
        let refused = Response::Error(ControlError::new(
            ErrorCode::NotApproved,
            "(vault unlock): expected the master password in the dialog | received: the dialog was denied",
        ));
        let (result, _, notices) = converse(&Command::VaultUnlock, &[locked, refused]);
        assert!(result.unwrap_err().to_string().ends_with("the dialog was denied"));
        assert_eq!(notices, [unlock_notice()]);

        // No account: the dialog would not open, so nothing announces one.
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let no_account =
            Response::Error(ControlError::new(ErrorCode::VaultLoggedOut, "logged out"));
        let (result, _, notices) = converse(&Command::VaultUnlock, &[logged_out, no_account]);
        assert_eq!(result.unwrap_err().to_string(), "logged out");
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn vault_login_asks_the_agent_only_when_a_login_is_due() {
        let login = |email: Option<&str>| Command::VaultLogin {
            email: email.map(str::to_owned),
            accept_kdf_change: false,
        };
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices) =
            converse(&login(Some("ana@example.com")), &[logged_out, unlocked.clone()]);
        assert_eq!(
            result.unwrap(),
            "Logged in as ana@example.com: the vault is unlocked, 2 SSH keys at hand.\n"
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"vault-status\"}\n{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\"}\n"
        );
        assert_eq!(notices, [login_notice()]);

        // A good session, named in other letters or not named at all: nothing to do.
        for email in [None, Some("ANA@example.com ")] {
            let (result, sent, notices) = converse(&login(email), std::slice::from_ref(&locked));
            assert!(result.unwrap().starts_with("Already logged in as ana@example.com."));
            assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");
            assert!(notices.is_empty(), "received: {notices:?}");
        }

        // The server wants a new login although the device holds the account.
        let stale = Response::Vault(VaultStatus {
            login_required: true,
            ..sample_vault(VaultState::Unlocked)
        });
        let (result, sent, notices) = converse(&login(None), &[stale, unlocked.clone()]);
        assert!(result.unwrap().starts_with("Logged in as ana@example.com"));
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-login\"}\n"),
            "received: {sent}"
        );
        assert_eq!(notices, [login_notice()]);

        // Another account: the agent is asked, and says a logout comes first. No dialog
        // opens for that, so nothing announces one.
        let other = Response::Error(ControlError::new(ErrorCode::Failed, "log out first"));
        let (result, _, notices) = converse(&login(Some("bob@example.com")), &[unlocked, other]);
        assert_eq!(result.unwrap_err().to_string(), "log out first");
        assert!(notices.is_empty(), "received: {notices:?}");
    }

    #[test]
    fn a_login_refused_for_single_sign_on_names_the_command() {
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let refused = Response::Error(
            ControlError::new(ErrorCode::Failed, "(vault login): SSO sign-in is required")
                .with_reason(chaveiro_proto::sso_required_reason(Some("acme"))),
        );
        let login = Command::VaultLogin { email: None, accept_kdf_change: false };
        let (result, _, _) = converse(&login, &[logged_out, refused]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(vault login): SSO sign-in is required\nThis account signs in with single sign-on. \
             Run `chaveiro vault login --sso acme`."
        );
    }

    #[test]
    fn a_login_refused_for_its_key_derivation_says_how_to_accept_it() {
        let logged_out = Response::Vault(sample_vault(VaultState::LoggedOut));
        let refused = Response::Error(ControlError::new(
            ErrorCode::KdfChanged,
            "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000",
        ));
        let login = Command::VaultLogin { email: None, accept_kdf_change: false };
        let (result, _, _) = converse(&login, &[logged_out, refused]);
        assert_eq!(
            result.unwrap_err().to_string(),
            "(server KDF): expected PBKDF2 600000 or stronger | received: PBKDF2 5000\n\
             Nothing was sent to the server. If your account uses these settings because you \
             set them in the web vault, run `chaveiro vault login --accept-kdf-change`; if you \
             did not, the server may not be the one you think it is."
        );
    }

    #[test]
    fn vault_sync_says_what_is_at_hand_or_why_nothing_came() {
        let synced = [Response::Vault(sample_vault(VaultState::Unlocked))];
        let (result, sent, notices) = converse(&Command::VaultSync, &synced);
        assert_eq!(result.unwrap(), "Vault synced: 2 SSH keys at hand.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-sync\"}\n");
        assert!(notices.is_empty());

        let locked = [Response::Error(ControlError::new(
            ErrorCode::VaultLocked,
            "(vault https://vault.example.com): expected an unlocked vault to sync | received: \
             locked; `chaveiro vault unlock` first",
        ))];
        let (result, _, _) = converse(&Command::VaultSync, &locked);
        assert!(
            result.unwrap_err().to_string().ends_with("`chaveiro vault unlock` first"),
            "(locked vault): expected the daemon's words passed on"
        );
    }

    #[test]
    fn vault_approve_names_each_vault_approved_and_whether_the_baseline_keeps_it() {
        let approved = |recorded| {
            Response::VaultSourceApproved(chaveiro_proto::VaultSourceApproved {
                approved: vec![chaveiro_proto::ApprovedVaultSource {
                    vault: "work".into(),
                    source: "vault.attacker.example (ana@example.com)".into(),
                }],
                recorded,
            })
        };

        let (result, sent, notices) = converse(&Command::VaultApproveSource, &[approved(true)]);
        assert_eq!(
            result.unwrap(),
            "Approved the vault work, which reads vault.attacker.example (ana@example.com).\n\
             The baseline of the configuration names them now.\n"
        );
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-approve-source\"}\n");
        assert!(notices.is_empty(), "(notices): expected none | received: {notices:?}");

        let (result, _, _) = converse(&Command::VaultApproveSource, &[approved(false)]);
        let text = result.unwrap();
        assert!(
            text.contains("Trusted until the agent stops") && text.contains("chaveiro reload"),
            "(not recorded): expected the limit and the way out | received: {text}"
        );
    }

    #[test]
    fn vault_approve_passes_a_refusal_on_in_the_daemons_words() {
        let refused = [Response::Error(
            chaveiro_proto::ControlError::new(
                chaveiro_proto::ErrorCode::Failed,
                "(vault approve-source): expected a baseline of the configuration that an unlock \
                 of this run verified | received: a baseline that waits for the first unlock of \
                 the vault; unlock it first",
            )
            .with_reason("baseline-not-verified"),
        )];
        let (result, _, _) = converse(&Command::VaultApproveSource, &refused);
        let failure = result.unwrap_err();
        assert!(
            failure.to_string().ends_with("unlock it first"),
            "(refusal): expected the daemon's words | received: {failure}"
        );
    }

    #[test]
    fn vault_approve_offers_the_terminal_because_the_password_is_typed_there() {
        assert!(Command::VaultApproveSource.row().may_ask_for_a_secret);
    }

    #[test]
    fn vault_logout_says_what_left_the_device() {
        let logged_out = [Response::Vault(sample_vault(VaultState::LoggedOut))];
        let (result, sent, notices) = converse(&Command::VaultLogout, &logged_out);
        assert_eq!(
            result.unwrap(),
            "Logged out: the account's offline copy, session and API key are off this device.\n"
        );
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-logout\"}\n");
        assert!(notices.is_empty());
    }

    #[test]
    fn vault_status_and_lock_print_the_vault() {
        let locked = [Response::Vault(sample_vault(VaultState::Locked))];
        let (result, sent, _) = converse(&Command::VaultStatus, &locked);
        assert!(result.unwrap().starts_with("vault https://vault.example.com\n"));
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-status\"}\n");

        let (result, _, _) = converse(in_json(&Command::VaultStatus), &locked);
        let parsed: VaultStatus = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(parsed, sample_vault(VaultState::Locked));

        let (result, sent, notices) = converse(&Command::VaultLock, &locked);
        assert_eq!(result.unwrap(), "The vault is locked.\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"vault-lock\"}\n");
        assert!(notices.is_empty());
    }

    impl Read for ScriptedDaemon {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.answers.read(buffer)
        }
    }

    impl Write for ScriptedDaemon {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.received.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn run<'a>(command: impl Into<Typed<'a>>, response: &Response) -> Result<String, Failure> {
        converse(command, std::slice::from_ref(response)).0
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Locked,
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: Vec::new(),
                origins: vec!["local".into()],
                gui_only: false,
                burst: true,
                sign_session: "off".to_owned(),
            },
            policy_edit: None,
            certificate: None,
        }
    }

    /// #208: `--vault` asks the agent whether it reads names, then sends the name with the
    /// command's request; without `--vault` nothing extra is sent.
    #[test]
    fn a_named_vault_is_sent_with_the_request_to_an_agent_that_reads_names() {
        let status = Response::Status(Box::new(DaemonStatus {
            capabilities: Some(chaveiro_proto::capabilities()),
            ..sample_status()
        }));
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let mut client = ScriptedDaemon::answering_each(&[status, locked.clone()]);
        name_the_vault(&mut client, Some("work")).unwrap();
        execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        assert_eq!(
            String::from_utf8(client.into_inner().received).unwrap(),
            "{\"version\":1,\"request\":\"status\"}\n\
             {\"version\":1,\"vault\":\"work\",\"request\":\"vault-lock\"}\n"
        );

        let mut client = ScriptedDaemon::answering_each(&[locked]);
        name_the_vault(&mut client, None).unwrap();
        execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        assert_eq!(
            String::from_utf8(client.into_inner().received).unwrap(),
            "{\"version\":1,\"request\":\"vault-lock\"}\n",
            "(no --vault): expected the request alone, for every vault"
        );
    }

    /// #208: an agent without `vault-names` answers for its one vault whatever the name,
    /// so `--vault` naming another is refused before the command's request; naming
    /// `default`, that one vault's, it goes ahead without the name.
    #[test]
    fn an_agent_that_does_not_read_names_is_refused_another_vault_before_anything_is_sent() {
        let older: Vec<String> = chaveiro_proto::capabilities()
            .into_iter()
            .filter(|name| name != capability::VAULT_NAMES)
            .collect();
        for capabilities in [Some(older), None] {
            let status = Response::Status(Box::new(DaemonStatus {
                capabilities: capabilities.clone(),
                ..sample_status()
            }));
            let mut client = ScriptedDaemon::answering_each(std::slice::from_ref(&status));
            let refused = name_the_vault(&mut client, Some("work")).unwrap_err();
            let message = refused.to_string();
            assert!(
                matches!(refused, Failure::OlderAgent(_))
                    && message.starts_with(
                        "(--vault \"work\"): expected an agent that lists vault-names | \
                         received: one that does not, which serves one vault, called \
                         \"default\"; nothing was sent"
                    ),
                "(agent listing {capabilities:?}): received {message}"
            );
            assert_eq!(
                String::from_utf8(client.into_inner().received).unwrap(),
                "{\"version\":1,\"request\":\"status\"}\n",
                "(agent listing {capabilities:?}): expected only the status asked"
            );

            let locked = Response::Vault(sample_vault(VaultState::Locked));
            let mut client = ScriptedDaemon::answering_each(&[status, locked]);
            name_the_vault(&mut client, Some("default")).unwrap();
            execute(&Command::VaultLock, false, &mut client, Style::PLAIN, &mut |_| {}, None)
                .unwrap();
            assert!(
                String::from_utf8(client.into_inner().received)
                    .unwrap()
                    .ends_with("{\"version\":1,\"request\":\"vault-lock\"}\n"),
                "(--vault default, agent listing {capabilities:?}): expected no name sent"
            );
        }
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 7,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 60,
            config_file: "/c/config.toml".into(),
            agent_endpoint: "/run/agent.sock".into(),
            identity_agent: "/run/agent.sock".into(),
            wsl_endpoint: None,
            wsl_listeners: Vec::new(),
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 1,
            unlocked_keys: 0,
            hardening: Vec::new(),
            sealing: None,
            helpers_readable: None,
            update_installed: false,
            update_available: None,
            update_install: None,
            window_shortcut: None,
            window_auto_type: false,
            vault: None,
            vaults: Vec::new(),
            credential_store: None,
            configuration: None,
            machine: Vec::new(),
            problems: Vec::new(),
            capabilities: None,
            sign_sessions: Vec::new(),
        }
    }

    #[test]
    fn save_adds_the_new_database_and_refuses_before_making_one_beside_a_vault() {
        let path = std::env::temp_dir().join("new.kdbx").to_str().unwrap().to_owned();
        let create = Command::VaultKeepassCreate { path: path.clone(), key_file: None, save: true };
        let status = |capabilities: Option<Vec<String>>| {
            Response::Status(Box::new(DaemonStatus {
                capabilities,
                vault: None,
                vaults: Vec::new(),
                ..sample_status()
            }))
        };
        let run = |responses: &[Response]| {
            let mut client = ScriptedDaemon::answering_each(responses);
            let text = execute(&create, false, &mut client, Style::PLAIN, &mut |_| {}, None);
            let received = client.into_inner().received;
            let sent: Vec<Request> = serde_json::Deserializer::from_slice(&received)
                .into_iter()
                .map(Result::unwrap)
                .collect();
            (text.map(|text| text.to_string()), sent)
        };
        let created = Response::KeepassCreated(chaveiro_proto::KeepassCreated {
            path: path.clone(),
            key_file: None,
            key_file_created: false,
            key_derivation: "Argon2id".into(),
        });
        let set_up = Response::VaultSetUp { config_file: "/c/config.toml".into() };

        let (text, sent) = run(&[status(Some(chaveiro_proto::capabilities())), created, set_up]);

        let text = text.unwrap();
        assert!(text.contains("/c/config.toml"), "(--save): received:\n{text}");
        assert!(!text.contains("[vault]"), "(--save): expected no lines to copy:\n{text}");
        assert_eq!(
            sent.last(),
            Some(&Request::VaultSetup {
                source: NewVaultSource::Keepass { path: path.clone(), key_file: None },
            }),
            "(--save): the setup sent"
        );
        // An agent that cannot add a vault: nothing is made.
        let (refused, sent) = run(&[status(None)]);
        assert!(refused.is_err(), "(older agent): expected a refusal");
        assert_eq!(sent, [Request::Status], "(older agent): expected no database made");
    }

    #[test]
    fn the_keepass_commands_send_absolute_files_and_say_the_dialog_asks() {
        let here = std::env::current_dir().unwrap();
        let in_here = |name: &str| here.join(name).to_str().unwrap().to_owned();
        let created = Response::KeepassCreated(chaveiro_proto::KeepassCreated {
            path: in_here("new.kdbx"),
            key_file: None,
            key_file_created: false,
            key_derivation: "Argon2id".into(),
        });
        let create = Command::VaultKeepassCreate {
            path: "new.kdbx".into(),
            key_file: Some("new.keyx".into()),
            save: false,
        };
        let mut client = ScriptedDaemon::answering_each(&[
            created.clone(),
            Response::Status(Box::new(DaemonStatus {
                vault: None,
                vaults: Vec::new(),
                ..sample_status()
            })),
        ]);
        let mut notices = Vec::new();
        let text = execute(
            &create,
            false,
            &mut client,
            Style::PLAIN,
            &mut |line| notices.push(line.to_owned()),
            None,
        )
        .unwrap();
        let received = client.into_inner().received;
        let sent: Request =
            serde_json::Deserializer::from_slice(&received).into_iter().next().unwrap().unwrap();
        assert_eq!(
            sent,
            Request::VaultKeepassCreate {
                path: in_here("new.kdbx"),
                key_file: Some(in_here("new.keyx")),
            },
            "(vault keepass create): request sent"
        );
        assert_eq!(notices, [new_database_notice()], "(vault keepass create): notices");
        assert!(text.starts_with("Created the KeePass database"), "received:\n{}", *text);

        let changed = Response::KeepassKeyChanged(chaveiro_proto::KeepassKeyChanged {
            path: in_here("new.kdbx"),
            password_changed: false,
            key_file: None,
            key_file_changed: true,
            key_file_created: false,
            quick_unlock_turned_off: false,
            vault_locked: false,
            old_copies: None,
        });
        let change = Command::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: true,
            keep_password: true,
        };
        let mut client = ScriptedDaemon::answering(&changed);
        let mut notices = Vec::new();
        let text = execute(
            &change,
            true,
            &mut client,
            Style::PLAIN,
            &mut |line| notices.push(line.to_owned()),
            None,
        )
        .unwrap();
        let sent: Request = serde_json::from_slice(&client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            Request::VaultKeepassChangeKey {
                key_file: None,
                remove_key_file: true,
                keep_password: true
            },
            "(vault keepass change-key): request sent"
        );
        assert_eq!(notices, [change_key_notice(true)], "(vault keepass change-key): notices");
        assert!(text.contains("\"key_file_changed\": true"), "(--json) received:\n{}", *text);
    }

    #[test]
    fn the_tpm_key_commands_send_their_request_and_say_the_dialog_asks() {
        let key = sample_key();
        let created = Response::SshTpmCreated { key: Box::new(key.clone()), pin: true };
        let make = Command::SshTpmNew { name: key.name.clone(), pin: true };
        let mut client = ScriptedDaemon::answering(&created);
        let mut notices = Vec::new();
        let text = execute(
            &make,
            false,
            &mut client,
            Style::PLAIN,
            &mut |line| notices.push(line.to_owned()),
            None,
        )
        .unwrap();
        let sent: Request = serde_json::from_slice(&client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            Request::SshTpmCreate { name: key.name.clone(), pin: true },
            "(ssh new --source tpm --pin): request sent"
        );
        assert_eq!(notices, [new_tpm_key_notice(true)], "(ssh new --source tpm --pin): notices");
        assert!(
            text.contains(&key.fingerprint) && text.ends_with(&format!("{}\n", key.public_key)),
            "(ssh new --source tpm): expected the fingerprint and the public key last | received:\n{}",
            *text
        );
        assert!(text.contains("PIN"), "(--pin): expected the PIN reminder | received:\n{}", *text);

        let json = Command::SshTpmNew { name: key.name.clone(), pin: false };
        let mut client = ScriptedDaemon::answering(&Response::SshTpmCreated {
            key: Box::new(key.clone()),
            pin: false,
        });
        let text = execute(&json, true, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            printed["key"]["fingerprint"], key.fingerprint,
            "(ssh new --source tpm --json): received:\n{}",
            *text
        );

        let deleted = Response::SshTpmDeleted {
            name: key.name.clone(),
            fingerprint: key.fingerprint.clone(),
            kept_key_name: None,
        };
        let remove = Command::SshTpmRemove { name: key.name.clone() };
        let mut client = ScriptedDaemon::answering(&deleted);
        let mut notices = Vec::new();
        let text = execute(
            &remove,
            false,
            &mut client,
            Style::PLAIN,
            &mut |line| notices.push(line.to_owned()),
            None,
        )
        .unwrap();
        let sent: Request = serde_json::from_slice(&client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            Request::SshTpmDelete { name: key.name.clone() },
            "(ssh rm): request sent"
        );
        assert_eq!(notices, [delete_device_key_notice()], "(ssh rm): notices");
        assert!(
            text.starts_with(&format!("Deleted the TPM key {}", key.name)),
            "(ssh rm): expected the deletion said | received:\n{}",
            *text
        );

        // A TPM key that was not the entry's is left alone, and the output says so.
        let kept = Response::SshTpmDeleted {
            name: key.name.clone(),
            fingerprint: key.fingerprint.clone(),
            kept_key_name: Some("chaveiro-ssh-ana-laptop".into()),
        };
        let mut client = ScriptedDaemon::answering(&kept);
        let text = execute(&remove, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        assert!(
            text.starts_with(&format!("Removed the entry {}", key.name))
                && text.contains("chaveiro-ssh-ana-laptop")
                && text.contains("left in the TPM")
                && !text.contains("Deleted"),
            "(ssh rm, key kept): expected the entry removed and the key said to stay | received:\n{}",
            *text
        );
        let json = Command::SshTpmRemove { name: key.name.clone() };
        let mut client = ScriptedDaemon::answering(&kept);
        let text = execute(&json, true, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            printed["kept_key_name"], "chaveiro-ssh-ana-laptop",
            "(ssh rm --json, key kept): received:\n{}",
            *text
        );
    }

    #[test]
    fn the_secure_enclave_key_commands_send_their_request_and_say_what_each_signature_asks() {
        let key = sample_key();
        let created = Response::SshEnclaveCreated {
            key: Box::new(key.clone()),
            access: SshEnclaveAccess::Biometry,
        };
        let make =
            Command::SshEnclaveNew { name: key.name.clone(), access: SshEnclaveAccess::Biometry };
        let mut client = ScriptedDaemon::answering(&created);
        let mut notices = Vec::new();
        let text = execute(
            &make,
            false,
            &mut client,
            Style::PLAIN,
            &mut |line| notices.push(line.to_owned()),
            None,
        )
        .unwrap();
        let sent: Request = serde_json::from_slice(&client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            Request::SshEnclaveCreate {
                name: key.name.clone(),
                access: SshEnclaveAccess::Biometry
            },
            "(ssh new --source secure-enclave --access biometry): request sent"
        );
        assert_eq!(
            notices,
            [new_enclave_key_notice()],
            "(ssh new --source secure-enclave): notices"
        );
        assert!(
            text.contains(&key.fingerprint)
                && text.contains("Touch ID only")
                && text.ends_with(&format!("{}\n", key.public_key)),
            "(ssh new --source secure-enclave): expected the fingerprint, the access and the public key last | received:\n{}",
            *text
        );
        let presence = Response::SshEnclaveCreated {
            key: Box::new(key.clone()),
            access: SshEnclaveAccess::Presence,
        };
        let mut client = ScriptedDaemon::answering(&presence);
        let text = execute(&make, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        assert!(
            text.contains("Touch ID or the login password"),
            "(access presence): expected it said | received:\n{}",
            *text
        );

        let json =
            Command::SshEnclaveNew { name: key.name.clone(), access: SshEnclaveAccess::Presence };
        let mut client = ScriptedDaemon::answering(&presence);
        let text = execute(&json, true, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (printed["key"]["fingerprint"].as_str(), printed["access"].as_str()),
            (Some(key.fingerprint.as_str()), Some("presence")),
            "(ssh new --source secure-enclave --json): received:\n{}",
            *text
        );

        // `ssh rm` sends the one request and words the answer of a Secure Enclave key.
        let deleted = Response::SshEnclaveDeleted {
            name: key.name.clone(),
            fingerprint: key.fingerprint.clone(),
        };
        let remove = Command::SshTpmRemove { name: key.name.clone() };
        let mut client = ScriptedDaemon::answering(&deleted);
        let text = execute(&remove, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        let sent: Request = serde_json::from_slice(&client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            Request::SshTpmDelete { name: key.name.clone() },
            "(ssh rm): request sent"
        );
        assert!(
            text.starts_with(&format!("Removed the Secure Enclave key {}", key.name)),
            "(ssh rm, Secure Enclave): expected the removal said | received:\n{}",
            *text
        );
        let json = Command::SshTpmRemove { name: key.name.clone() };
        let mut client = ScriptedDaemon::answering(&deleted);
        let text = execute(&json, true, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
        let printed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            printed["fingerprint"], key.fingerprint,
            "(ssh rm --json, Secure Enclave): received:\n{}",
            *text
        );
    }

    #[test]
    fn an_empty_file_name_is_refused_before_anything_is_sent() {
        let create =
            Command::VaultKeepassCreate { path: String::new(), key_file: None, save: false };
        let mut client = ScriptedDaemon::answering(&Response::Stopping);
        let failure =
            execute(&create, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap_err();
        assert!(
            matches!(&failure, Failure::FileName(message) if message.starts_with("(vault keepass create): expected a file name")),
            "(empty file): expected Failure::FileName | received: {failure:?}"
        );
        assert!(client.into_inner().received.is_empty(), "(empty file): expected nothing sent");
    }

    #[test]
    fn each_command_sends_its_request() {
        let cases = [
            (
                Command::Status,
                Response::Status(Box::new(sample_status())),
                "{\"version\":1,\"request\":\"status\"}\n",
            ),
            (
                Command::SshKeys { format: KeysFormat::Table },
                Response::SshKeys { keys: vec![sample_key()] },
                "{\"version\":1,\"request\":\"ssh-keys\"}\n",
            ),
            (
                Command::SshLock { key: Some("work".into()) },
                Response::SshLocked { locked: 1 },
                "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n",
            ),
            (
                Command::Reload,
                Response::Reloaded { keys: 0, problems: Vec::new() },
                "{\"version\":1,\"request\":\"reload\"}\n",
            ),
            (Command::Stop, Response::Stopping, "{\"version\":1,\"request\":\"stop\"}\n"),
            (
                Command::Gui,
                Response::WindowOpened { already: false },
                "{\"version\":1,\"request\":\"open-window\"}\n",
            ),
        ];
        for (command, response, expected) in cases {
            let mut client = ScriptedDaemon::answering(&response);
            execute(&command, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap();
            let sent = String::from_utf8(client.into_inner().received).unwrap();
            assert_eq!(sent, expected, "command {command:?}");
        }
    }

    #[test]
    fn ssh_add_sends_the_entry_and_prints_what_was_written() {
        let add = Command::SshAdd(KeyFileToAdd {
            file: "~/.ssh/work".into(),
            name: Some("work".into()),
            gate: Some("none".into()),
            ..KeyFileToAdd::default()
        });
        let added = Response::SshKeyAdded {
            key: Box::new(sample_key()),
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
        };
        let (result, sent, notices) = converse(&add, &[added]);
        let text = result.unwrap();
        assert!(
            text.contains("[keys.work]\npath = \"~/.ssh/work\"\ngate = \"none\"\n")
                && text.contains("The agent serves work, SHA256:abc."),
            "(ssh add): expected the entry and the served key | received: {text}"
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"ssh-add\",\"name\":\"work\",\
             \"path\":\"~/.ssh/work\",\"gate\":\"none\"}\n"
        );
        assert_eq!(notices, [add_key_notice()], "(ssh add --gate): expected the dialog notice");
    }

    #[test]
    fn ssh_rm_of_a_key_file_says_the_file_stays() {
        let remove = Command::SshTpmRemove { name: "work".into() };
        let removed = Response::SshEntryRemoved { name: "work".into(), path: "~/.ssh/work".into() };
        let (result, _, _) = converse(&remove, &[removed]);
        assert_eq!(
            result.unwrap(),
            "Removed the entry work from the configuration. The key file ~/.ssh/work stays.\n"
        );
    }

    #[test]
    fn an_empty_key_list_says_whether_configured_keys_failed_to_load() {
        let table = Command::SshKeys { format: KeysFormat::Table };
        let none_served = Response::SshKeys { keys: Vec::new() };
        // No key configured: add one.
        let (result, sent, _) =
            converse(&table, &[none_served.clone(), Response::Status(Box::new(sample_status()))]);
        assert!(
            result.unwrap().starts_with("No SSH keys are served. Add a key file"),
            "(nothing configured): expected the advice to add a key"
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"ssh-keys\"}\n{\"version\":1,\"request\":\"status\"}\n"
        );

        // A key and a vault that failed: the hardening problem is not one of them.
        let failed = DaemonStatus {
            problems: vec![
                a_problem(Some(ProblemKind::Key), "work"),
                a_problem(Some(ProblemKind::Hardening), "hardening"),
                a_problem(Some(ProblemKind::Vault), "vault"),
            ],
            ..sample_status()
        };
        let (result, _, _) = converse(&table, &[none_served, Response::Status(Box::new(failed))]);
        assert_eq!(
            result.unwrap(),
            "No SSH keys are served: the agent reported 2 problems loading the configured keys. \
             `chaveiro status` shows them.\n"
        );
    }

    /// What `ssh keys` prints for a daemon that serves no key and reports `status`.
    fn no_keys_with(status: DaemonStatus) -> String {
        let (result, _, _) = converse(
            &Command::SshKeys { format: KeysFormat::Table },
            &[Response::SshKeys { keys: Vec::new() }, Response::Status(Box::new(status))],
        );
        result.unwrap()
    }

    /// A status problem as an agent builds it, of `kind` and about `subject`.
    fn a_problem(kind: Option<ProblemKind>, subject: &str) -> Problem {
        Problem { explanation: None, kind, subject: subject.into(), message: "not found".into() }
    }

    #[test]
    fn notices_of_the_daemon_are_not_counted_as_failed_keys() {
        // A reload that wants a restart, and weakened protection: none of them is a key.
        let notices = DaemonStatus {
            problems: vec![
                a_problem(Some(ProblemKind::Agent), "agent.prompter"),
                a_problem(Some(ProblemKind::Agent), "vault.server"),
                a_problem(Some(ProblemKind::Hardening), "hardening"),
                // A certificate that is not offered leaves its key served.
                a_problem(Some(ProblemKind::Certificate), "work"),
                // A kind from an agent newer than this client is no key either.
                a_problem(Some(ProblemKind::Other), "proxy"),
            ],
            ..sample_status()
        };
        assert!(
            no_keys_with(notices).starts_with("No SSH keys are served. Add a key file"),
            "(only notices): expected the advice to add a key"
        );
    }

    #[test]
    fn keys_named_like_notices_are_counted_by_their_kind() {
        // A key named "hardening" failed and so did a protection measure. Keys carry the
        // other subjects the agent uses for its own problems too, a vault key whose item
        // has such a name among them, though no entry of the file names it.
        let status = DaemonStatus {
            problems: vec![
                a_problem(Some(ProblemKind::Key), "hardening"),
                a_problem(Some(ProblemKind::Hardening), "hardening"),
                a_problem(Some(ProblemKind::Agent), "agent.prompter"),
                a_problem(Some(ProblemKind::Key), "vault.server"),
                a_problem(Some(ProblemKind::Key), "agent.prompter"),
            ],
            ..sample_status()
        };

        assert_eq!(
            no_keys_with(status),
            "No SSH keys are served: the agent reported 3 problems loading the configured keys. \
             `chaveiro status` shows them.\n"
        );
    }

    #[test]
    fn an_agent_without_kinds_is_judged_by_the_subjects_it_used_to_give() {
        let older = DaemonStatus {
            problems: vec![
                a_problem(None, "work"),
                a_problem(None, "vault"),
                a_problem(None, "hardening"),
                a_problem(None, "agent.prompter"),
                a_problem(None, "vault.server"),
            ],
            ..sample_status()
        };

        assert_eq!(
            no_keys_with(older),
            "No SSH keys are served: the agent reported 2 problems loading the configured keys. \
             `chaveiro status` shows them.\n"
        );
    }

    #[test]
    fn a_vault_that_is_locked_or_logged_out_is_why_no_key_is_served() {
        let with_vault =
            |state| DaemonStatus { vault: Some(sample_vault(state)), ..sample_status() };
        let locked = no_keys_with(with_vault(VaultState::Locked));
        assert!(locked.contains("vault is locked") && locked.contains("chaveiro vault unlock"));
        let logged_out = no_keys_with(with_vault(VaultState::LoggedOut));
        assert!(logged_out.contains("chaveiro vault login"), "received: {logged_out}");
        // Unlocked and empty is a vault without keys: nothing to unlock.
        let unlocked = no_keys_with(with_vault(VaultState::Unlocked));
        assert!(
            unlocked.starts_with("No SSH keys are served. Add a key file"),
            "received: {unlocked}"
        );

        // The default vault is open and another one is not: that one is named.
        let row = |name: &str, state| chaveiro_proto::VaultRow {
            name: name.into(),
            status: sample_vault(state),
            lock_after: "never".into(),
            relock_on: Vec::new(),
            quick_unlock: None,
        };
        let several = |second| DaemonStatus {
            vaults: vec![row("default", VaultState::Unlocked), row("work", second)],
            ..with_vault(VaultState::Unlocked)
        };
        for (state, command) in [
            (VaultState::Locked, "`chaveiro vault unlock --vault work`"),
            (VaultState::LoggedOut, "`chaveiro vault login --vault work`"),
        ] {
            let text = no_keys_with(several(state));
            assert!(text.contains(command), "(second vault {state:?}): received: {text}");
        }

        // Failed keys come first: a vault to open does not explain them.
        let failed = DaemonStatus {
            problems: vec![a_problem(Some(ProblemKind::Key), "work")],
            ..with_vault(VaultState::Locked)
        };
        assert!(no_keys_with(failed).contains("1 problem"), "(failed key and locked vault)");
    }

    #[test]
    fn a_json_list_of_no_keys_asks_nothing_more() {
        let (result, sent, _) = converse(
            &Command::SshKeys { format: KeysFormat::Json },
            &[Response::SshKeys { keys: Vec::new() }],
        );
        assert_eq!(result.unwrap(), "[]\n");
        assert_eq!(sent, "{\"version\":1,\"request\":\"ssh-keys\"}\n");
    }

    #[test]
    fn answers_are_printed_in_the_format_asked_for() {
        let keys = Response::SshKeys { keys: vec![sample_key()] };
        let table = run(&Command::SshKeys { format: KeysFormat::Table }, &keys).unwrap();
        assert!(table.starts_with("NAME  TYPE"), "received: {table}");
        let public = run(&Command::SshKeys { format: KeysFormat::Public }, &keys).unwrap();
        assert_eq!(public, "ssh-ed25519 AAAA work\n");
        let json = run(&Command::SshKeys { format: KeysFormat::Json }, &keys).unwrap();
        let parsed: Vec<SshKey> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, [sample_key()]);

        let status = Response::Status(Box::new(sample_status()));
        let text = run(&Command::Status, &status).unwrap();
        assert!(text.starts_with("chaveiro-agent 0.1.0 · pid 7 · up 1m\n"), "received: {text}");
        let json = run(in_json(&Command::Status), &status).unwrap();
        assert_eq!(serde_json::from_str::<DaemonStatus>(&json).unwrap(), sample_status());

        // The standing of the configuration is in the JSON as well as in the text.
        let unverified = Response::Status(Box::new(DaemonStatus {
            configuration: Some(chaveiro_proto::ConfigurationStatus {
                explanation: None,
                verified: false,
                detail: "not verified: no baseline of the configuration yet".into(),
            }),
            ..sample_status()
        }));
        let json = run(in_json(&Command::Status), &unverified).unwrap();
        assert!(
            json.contains("\"verified\": false"),
            "(status --json): expected the configuration standing | received: {json}"
        );
        let text = run(&Command::Status, &unverified).unwrap();
        assert!(
            text.contains("baseline  not verified: no baseline of the configuration yet"),
            "(status): expected the baseline row | received: {text}"
        );

        assert_eq!(
            run(&Command::SshLock { key: None }, &Response::SshLocked { locked: 2 }).unwrap(),
            "Locked 2 keys.\n"
        );
        let problem = a_problem(Some(ProblemKind::Key), "old");
        assert_eq!(
            run(&Command::Reload, &Response::Reloaded { keys: 1, problems: vec![problem] })
                .unwrap(),
            "Configuration reloaded: 1 key served.\n\nproblems\n  old  not found\n"
        );
        assert_eq!(
            run(&Command::Stop, &Response::Stopping).unwrap(),
            "The agent locked its keys and is stopping.\n"
        );
        assert_eq!(
            run(&Command::Gui, &Response::WindowOpened { already: false }).unwrap(),
            "The agent opened its window.\n"
        );
        assert_eq!(
            run(&Command::Gui, &Response::WindowOpened { already: true }).unwrap(),
            "The window is open already; the agent brought it forward.\n"
        );
    }

    /// `chaveiro log` against a daemon that gives `responses` in turn: what it printed, what
    /// the daemon was sent, and the status.
    fn logged_with(json: bool, responses: &[Response]) -> (Result<Logged, Failure>, String) {
        let mut client = ScriptedDaemon::answering_each(responses);
        let result = log(&mut client, Style::PLAIN, 7, json);
        (result, String::from_utf8(client.into_inner().received).unwrap())
    }

    fn one_break() -> AuditChainBreak {
        AuditChainBreak {
            file: "audit.jsonl".into(),
            line: Some(3),
            problem: AuditChainProblem::Mismatch,
            expected: "aa".into(),
            found: Some("bb".into()),
        }
    }

    #[test]
    fn log_asks_for_the_entries_and_then_for_the_check_of_the_chain() {
        let (result, sent) = logged_with(
            true,
            &[
                Response::AuditTail { records: Vec::new() },
                Response::AuditChain { breaks: Vec::new() },
            ],
        );
        assert_eq!(
            result.unwrap(),
            Logged { listing: String::new(), findings: String::new(), chain_broken: false }
        );
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"audit-tail\",\"limit\":7}\n\
             {\"version\":1,\"request\":\"audit-verify\"}\n"
        );
    }

    #[test]
    fn log_reports_a_broken_chain_and_still_lists_the_entries() {
        let (result, _) = logged_with(
            false,
            &[
                Response::AuditTail { records: Vec::new() },
                Response::AuditChain { breaks: vec![one_break()] },
            ],
        );
        let logged = result.unwrap();
        assert_eq!(logged.listing, "The audit log is empty.\n");
        assert!(logged.chain_broken, "(chain with a break): expected it reported as broken");
        assert!(
            logged
                .findings
                .contains("audit.jsonl line 3: expected the hash of the line before it to be aa"),
            "received: {}",
            logged.findings
        );
    }

    #[test]
    fn log_lists_the_entries_of_an_agent_that_cannot_check_the_chain() {
        let older = Response::Error(ControlError::new(
            ErrorCode::UnknownRequest,
            "(request): expected one of the known | received: \"audit-verify\"",
        ));
        let (result, _) = logged_with(false, &[Response::AuditTail { records: Vec::new() }, older]);
        let logged = result.unwrap();
        assert_eq!(logged.listing, "The audit log is empty.\n");
        assert!(!logged.chain_broken, "(an agent that cannot check): expected no verdict");
        assert!(
            logged.findings.starts_with("The agent is older than the hash chain"),
            "received: {}",
            logged.findings
        );
    }

    #[test]
    fn log_fails_on_an_answer_of_another_kind() {
        let (result, _) = logged_with(false, &[Response::Stopping]);
        assert!(
            matches!(result, Err(Failure::UnexpectedAnswer { request: "audit-tail" })),
            "received: {result:?}"
        );
        let (result, _) =
            logged_with(false, &[Response::AuditTail { records: Vec::new() }, Response::Stopping]);
        assert!(
            matches!(result, Err(Failure::UnexpectedAnswer { request: "audit-verify" })),
            "received: {result:?}"
        );
    }

    #[test]
    fn refusal_from_the_daemon_is_the_failure() {
        let refused = Response::Error(ControlError::new(
            ErrorCode::UnknownKey,
            "(key): expected one of: work | received: \"wrok\"",
        ));
        let failure = run(&Command::SshLock { key: Some("wrok".into()) }, &refused).unwrap_err();
        assert_eq!(failure.to_string(), "(key): expected one of: work | received: \"wrok\"");
    }

    #[test]
    fn reload_prints_a_refusal_whole() {
        let (result, _, notices) =
            converse(&Command::Reload, &[Response::Reloaded { keys: 1, problems: Vec::new() }]);
        assert_eq!(result.unwrap(), "Configuration reloaded: 1 key served.\n");
        // The notice is main's to print, once the file is known to read.
        assert!(notices.is_empty(), "received: {notices:?}");

        let refused = "(reload): expected an approval of what it loosens in the dialog | \
                       received: the dialog was denied\nThe agent keeps the configuration in force.";
        let (result, _, _) = converse(
            &Command::Reload,
            &[Response::Error(
                ControlError::new(ErrorCode::NotApproved, refused).with_reason("user-denied"),
            )],
        );
        assert_eq!(result.unwrap_err().to_string(), refused);
    }

    #[test]
    fn a_reload_that_leaves_problems_says_so_for_the_exit_status() {
        let problem = a_problem(Some(ProblemKind::Key), "old");
        let mut client = ScriptedDaemon::answering_each(&[
            Response::Reloaded { keys: 1, problems: vec![problem] },
            Response::Reloaded { keys: 1, problems: Vec::new() },
        ]);

        let with_problem = reload(&mut client, Style::PLAIN).unwrap();
        assert!(with_problem.problems_left, "(problems left): expected true");
        assert_eq!(
            with_problem.report,
            "Configuration reloaded: 1 key served.\n\nproblems\n  old  not found\n"
        );

        let clean = reload(&mut client, Style::PLAIN).unwrap();
        assert!(!clean.problems_left, "(problems left): expected false");
        assert_eq!(clean.report, "Configuration reloaded: 1 key served.\n");

        let failure = reload(&mut ScriptedDaemon::answering(&Response::Stopping), Style::PLAIN);
        assert_eq!(
            failure.unwrap_err().to_string(),
            "(control response): expected the answer to \"reload\" | received: an answer of another kind"
        );
    }

    #[test]
    fn the_reload_notice_waits_for_a_configuration_that_reads() {
        let directory =
            std::env::temp_dir().join(format!("chaveiro-reload-notice-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let file = directory.join("config.toml");

        std::fs::write(&file, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();
        let valid = reload_may_ask(&file);
        std::fs::write(&file, "[keys.work\npath = ").unwrap();
        let syntax_error = reload_may_ask(&file);
        std::fs::write(&file, "[keys.work]\npath = \"~/k\"\ngate = \"sometimes\"\n").unwrap();
        let bad_value = reload_may_ask(&file);
        std::fs::remove_file(&file).unwrap();
        let missing = reload_may_ask(&file);
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(valid, "(valid file): expected the notice");
        assert!(!syntax_error, "(TOML syntax error): expected no notice");
        assert!(!bad_value, "(invalid gate): expected no notice");
        assert!(missing, "(no file): expected the notice, an empty configuration can loosen");
    }

    #[test]
    fn the_reload_notice_is_judged_on_the_file_the_agent_reads() {
        let directory = std::env::temp_dir()
            .join(format!("chaveiro-reload-notice-agent-file-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let broken = directory.join("elsewhere.toml");
        std::fs::write(&broken, "[keys.work\npath = ").unwrap();
        let readable = directory.join("started-with.toml");
        std::fs::write(&readable, "[agent]\nprompt_timeout = \"30s\"\n").unwrap();
        let status_of = |file: &Path| {
            Response::Status(Box::new(DaemonStatus {
                config_file: file.display().to_string(),
                ..sample_status()
            }))
        };

        // The default file would not read, but this agent was started with another one.
        let mut client = ScriptedDaemon::answering(&status_of(&readable));
        let wanted = reload_notice_wanted(&mut client).unwrap();
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        let mut client = ScriptedDaemon::answering(&status_of(&broken));
        let unwanted = reload_notice_wanted(&mut client).unwrap();
        let other = reload_notice_wanted(&mut ScriptedDaemon::answering(&Response::Stopping));
        std::fs::remove_dir_all(&directory).unwrap();

        assert!(wanted, "(agent's file {}): expected the notice", readable.display());
        assert_eq!(sent, "{\"version\":1,\"request\":\"status\"}\n");
        assert!(!unwanted, "(agent's file {}): expected no notice", broken.display());
        assert_eq!(
            other.unwrap_err().to_string(),
            "(control response): expected the answer to \"status\" | received: an answer of another kind"
        );
    }

    /// A refusal may repeat an item's name or a server's answer. It keeps its lines and
    /// loses what steers a terminal; `--json` carries a name as it is.
    #[test]
    fn a_refusal_cannot_steer_the_terminal_and_json_keeps_the_name() {
        let refusal = ControlError::new(ErrorCode::Failed, "no\u{1b}[2K\r\n\u{202e}item");
        assert_eq!(Failure::KeyInput(refusal.message.clone()).to_string(), "no[2K\nitem");
        assert_eq!(Failure::Call(CallError::Refused(refusal)).to_string(), "no[2K\nitem");
        let written = Response::VaultWritten(VaultWritten {
            item: "Mail\u{1b}[2K".into(),
            item_id: "0b9c1a6e".into(),
            sync_problem: None,
            deleted_for_good: false,
        });
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let remove = Command::VaultRm { item: "Mail".into() };
        let (json, ..) = converse_write(in_json(&remove), &[unlocked, written]);
        let json = json.unwrap();
        assert!(
            json.contains("\"Mail\\u001b[2K\""),
            "(--json): expected the name as it is | received: {json}"
        );
    }

    #[test]
    fn answer_of_another_kind_is_named_with_the_request() {
        let failure = run(&Command::Reload, &Response::Stopping).unwrap_err();
        assert_eq!(
            failure.to_string(),
            "(control response): expected the answer to \"reload\" | received: an answer of another kind"
        );
    }

    /// A command line for each row of the table, and for each variant that shares a row.
    const LINES: [&str; 76] = [
        "help",
        "--version",
        "status",
        "ssh keys",
        "ssh lock",
        "ssh unlock work",
        "ssh new work",
        "ssh import id_ed25519",
        "ssh new work --source tpm",
        "ssh new work --source secure-enclave",
        "ssh add id_ed25519",
        "ssh rm work",
        "ssh setup",
        "ssh setup --apply",
        "ssh setup --undo",
        "vault",
        "vault unlock",
        "vault lock",
        "vault sync",
        "vault approve",
        "vault list",
        "vault get Mail",
        "vault get Mail --copy",
        "run --env A=Mail/password -- gh",
        "git-credential get",
        "vault attachment get Mail codes.txt --output unused-output-of-a-test.txt",
        "vault add Mail",
        "vault add Mail --type note --favorite",
        "vault edit Mail --username ana",
        "vault edit Mail --type card --brand Visa",
        "vault edit Mail --type ssh-key --gate none",
        "vault rm Mail",
        "vault import export.json",
        "vault export export.json",
        "vault move Mail --to work",
        "vault restore Mail",
        "vault folder list",
        "vault folder create Work",
        "vault folder rename Work Office",
        "vault folder move Work --top-level",
        "vault folder remove Work",
        "vault folder restore Work",
        "vault trash empty",
        "vault trash delete Mail",
        "vault history Mail",
        "vault history show Mail 1",
        "vault history restore Mail 1",
        "vault history remove Mail",
        "vault generate",
        "vault login",
        "vault login --sso",
        "vault login --api-key",
        "vault logout",
        "vault quick-unlock",
        "vault quick-unlock enable",
        "vault quick-unlock disable",
        "vault keepass create new.kdbx",
        "vault keepass change-key --no-key-file",
        "vault keepass settings",
        "vault keepass settings --cipher aes256",
        "browser list",
        "browser revoke Edge",
        "browser setup",
        "browser setup --apply",
        "browser setup --undo",
        "gui",
        "log",
        "reload",
        "stop",
        "stop --force",
        "autostart",
        "wsl status",
        "update check",
        "update stage",
        "update apply",
        "update apply --yes",
    ];

    /// Rows of words that mean the same as another row's command.
    const OTHER_NAMES: [&str; 6] = [
        "ssh status",
        "vault status",
        "autostart enable",
        "autostart disable",
        "wsl install",
        "wsl uninstall",
    ];

    /// `vault trash delete` was parsed and implemented and its dispatch left out, so the
    /// user got [`Failure::NotForTheDaemon`]. Each command has to be carried out by the
    /// function its route names, and refused by the others.
    #[test]
    fn every_command_is_carried_out_by_the_function_its_route_names() {
        let daemon = || {
            ScriptedDaemon::answering_each(&[
                Response::Vault(sample_vault(VaultState::Unlocked)),
                status_with_dialog(true),
                status_with_dialog(true),
            ])
        };
        let carries_out = |result: Result<Zeroizing<String>, Failure>| {
            !matches!(result, Err(Failure::NotForTheDaemon))
        };
        let mut rows: Vec<&str> = Vec::new();
        for line in LINES {
            let command = crate::cli::parse(line.split(' ').map(std::ffi::OsString::from))
                .unwrap_or_else(|error| panic!("({line}): expected a command | received: {error}"));
            let route = command.row().route;
            rows.push(command.row().words);
            let requests = execute(&command, false, &mut daemon(), Style::PLAIN, &mut |_| {}, None);
            let writes = write_to_vault(
                &command,
                false,
                &mut daemon(),
                &mut |_, _| Ok(SecretText::new("correct horse".to_owned())),
                &mut |_, _, _| Ok(SecretText::new("correct horse".to_owned())),
                &mut |_| {},
                None,
            );
            let makes_a_key = create_ssh_key(
                &command,
                false,
                &mut daemon(),
                &mut |_, _| Ok(SecretText::new("correct horse".to_owned())),
                &mut |_| {},
                None,
            );
            assert_eq!(
                (carries_out(requests), carries_out(writes), carries_out(makes_a_key)),
                (route == Route::Request, route == Route::Write, route == Route::NewSshKey),
                "({line}): expected only the function of {route:?} to carry it out"
            );
        }
        for row in &crate::command_table::ROWS {
            assert!(
                rows.contains(&row.words) || OTHER_NAMES.contains(&row.words),
                "({}): expected a command line of LINES for this row | received: none",
                row.words
            );
        }
    }

    #[test]
    fn local_commands_never_reach_the_daemon() {
        for command in [
            Command::Help,
            Command::Version,
            Command::SshSetup,
            Command::BrowserSetup,
            Command::BrowserSetupApply { yes: true },
            Command::BrowserSetupUndo { yes: true },
            Command::Autostart(AutostartAction::Enable),
            Command::Update { action: UpdateAction::Check { channel: None } },
            Command::Update { action: UpdateAction::Stage },
            Command::ForceStop { ansi_code_page: false },
            Command::VaultGenerate { rules: PasswordRules::default() },
        ] {
            let mut client = ScriptedDaemon::answering(&Response::Stopping);
            let failure =
                execute(&command, false, &mut client, Style::PLAIN, &mut |_| {}, None).unwrap_err();
            assert!(matches!(failure, Failure::NotForTheDaemon), "received: {failure}");
            assert!(client.into_inner().received.is_empty());
        }
    }

    /// The passwords a user was asked for: where from, and for which item.
    type PasswordsRead = Vec<(PasswordSource, String)>;

    /// A user who types `typed` whenever a password is read, and the reads it was asked
    /// for.
    struct TypesAPassword {
        typed: &'static str,
        asked: PasswordsRead,
    }

    impl TypesAPassword {
        fn read(&mut self, source: PasswordSource, item: &str) -> Result<SecretText, String> {
            self.asked.push((source, item.to_owned()));
            Ok(SecretText::new(self.typed.to_owned()))
        }
    }

    /// Runs write `command` against a daemon that gives `responses`, with a user who types
    /// `correct horse`. Returns the result, what the daemon was sent, what the user was
    /// told, and the passwords read.
    fn converse_write<'a>(
        command: impl Into<Typed<'a>>,
        responses: &[Response],
    ) -> (Result<String, Failure>, String, Vec<String>, PasswordsRead) {
        let Typed { command, json, vault } = command.into();
        let mut client = ScriptedDaemon::answering_each(responses);
        client.name_vault(vault.map(str::to_owned));
        let mut notices = Vec::new();
        let mut user = TypesAPassword { typed: "correct horse", asked: Vec::new() };
        let result = write_to_vault(
            command,
            json,
            &mut client,
            &mut |source, item| user.read(source, item),
            &mut |_, prompt, _| {
                Err(format!("(test): expected no hidden value read | received: {prompt}"))
            },
            &mut |text| notices.push(text.to_owned()),
            None,
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices, user.asked)
    }

    #[test]
    fn secrets_given_without_a_value_are_typed_once_each_and_sent_in_place() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let mut client = ScriptedDaemon::answering_each(&[unlocked, written("Mail", None)]);
        let pending = VaultCustomField {
            name: "pin".into(),
            value: SecretText::new(String::new()),
            hidden: Some(true),
            kind: None,
        };
        let command = Command::VaultAdd {
            login: VaultLogin {
                name: "Mail".into(),
                fields: vec![
                    VaultCustomField {
                        name: "team".into(),
                        value: SecretText::new("infra".into()),
                        hidden: None,
                        kind: None,
                    },
                    pending,
                ],
                ..VaultLogin::default()
            },
            password: PasswordSource::Generate(PasswordRules::default()),
            asked: vec![
                AskedSecret::HiddenField { name: "pin".into(), index: 1 },
                AskedSecret::Totp,
            ],
            secrets_stdin: false,
            place: None,
        };
        let mut prompts = Vec::new();
        let mut typed = ["4321", "JBSWY3DPEHPK3PXP"].into_iter();

        write_to_vault(
            &command,
            false,
            &mut client,
            &mut |_, _| Err("(test): expected no password read".to_owned()),
            &mut |_, prompt, what| {
                prompts.push((prompt.to_owned(), what.to_owned()));
                Ok(SecretText::new(typed.next().unwrap_or_default().to_owned()))
            },
            &mut |_| {},
            None,
        )
        .unwrap();

        assert_eq!(
            prompts,
            [
                ("Value of hidden field pin for Mail: ".to_owned(), "hidden field pin".to_owned()),
                ("TOTP secret for Mail: ".to_owned(), "TOTP secret".to_owned()),
            ]
        );
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert!(
            sent.contains(r#""totp":"JBSWY3DPEHPK3PXP""#)
                && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#)
                && sent.contains(r#"{"name":"team","value":"infra"}"#),
            "(request): expected the typed values in place | received: {sent}"
        );
    }

    /// What a script does: `vault add` with a password, a TOTP secret and a hidden field in
    /// one call, all from standard input, none among the arguments. The readers are the
    /// ones `main` hands to [`write_to_vault`] under `--secrets-stdin`.
    #[test]
    fn a_script_sets_a_password_a_totp_secret_and_a_hidden_field_from_stdin() {
        const SECRETS: [&str; 3] = ["correct horse", "JBSWY3DPEHPK3PXP", "4321"];
        let arguments =
            ["vault", "add", "Mail", "--secrets-stdin", "--totp", "--hidden-field", "pin"];
        let command = crate::cli::parse(arguments.map(std::ffi::OsString::from)).unwrap();
        assert!(
            !arguments
                .iter()
                .any(|argument| SECRETS.iter().any(|secret| argument.contains(secret))),
            "(arguments): expected no secret among them | received: {arguments:?}"
        );
        let names = command.secrets_stdin_names().unwrap();
        let mut stdin = Cursor::new(
            "totp=JBSWY3DPEHPK3PXP\r\npassword=correct horse\n\nhidden-field pin=4321\n",
        );
        let secrets = std::cell::RefCell::new(SecretsFromStdin::read(&mut stdin, &names).unwrap());
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let mut client = ScriptedDaemon::answering_each(&[unlocked, written("Mail", None)]);

        write_to_vault(
            &command,
            false,
            &mut client,
            &mut |source, _| {
                assert_eq!(source, PasswordSource::Prompt, "(password source)");
                secrets.borrow_mut().take("password")
            },
            &mut |secret, _, _| secrets.borrow_mut().take(&secret.stdin_name()),
            &mut |_| {},
            None,
        )
        .unwrap();

        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert!(
            sent.contains(r#""password":"correct horse""#)
                && sent.contains(r#""totp":"JBSWY3DPEHPK3PXP""#)
                && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#),
            "(request): expected the three secrets from standard input | received: {sent}"
        );
    }

    #[test]
    fn a_field_order_goes_only_to_an_agent_that_lists_it() {
        let command = Command::VaultEditItem {
            item: "Visa".into(),
            changes: ItemChanges::Card(VaultCardChanges {
                field_order: Some(vec!["PIN".into(), "bank".into()]),
                ..VaultCardChanges::default()
            }),
            asked: Vec::new(),
            secrets_stdin: false,
        };
        let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
        let status = |capabilities: Option<Vec<String>>| {
            Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
        };

        let (result, sent, _, _) = converse_write(
            &command,
            &[unlocked(), status(Some(chaveiro_proto::capabilities())), written("Visa", None)],
        );
        assert!(result.is_ok(), "(agent listing the order): received {result:?}");
        assert!(
            sent.contains(r#""field_order":["PIN","bank"]"#),
            "(request): expected the order sent | received: {sent}"
        );

        let older = vec!["status".to_owned(), "vault-edit-card".to_owned()];
        for capabilities in [Some(older), None] {
            let (result, sent, _, _) =
                converse_write(&command, &[unlocked(), status(capabilities.clone())]);
            let error = result.unwrap_err().to_string();
            assert!(
                error.starts_with(
                    "(--field-order): expected an agent that lists vault-field-order | \
                     received: one that does not"
                ) && error.contains("Restart it"),
                "(agent listing {capabilities:?}): received {error}"
            );
            assert!(!sent.contains("vault-edit-card"), "(older agent): nothing sent | {sent}");
        }
    }

    #[test]
    fn a_merge_goes_only_to_an_agent_that_lists_the_merge_preview_and_sends_the_picks() {
        let command = Command::VaultMove {
            item: "GitHub".into(),
            to: "work".into(),
            into: Some("GitHub (work)".into()),
            keep: vec![
                VaultMergePick {
                    field: "password".into(),
                    keep: chaveiro_proto::VaultMergeKeep::Source,
                },
                VaultMergePick {
                    field: "field:pin".into(),
                    keep: chaveiro_proto::VaultMergeKeep::Both,
                },
            ],
        };
        let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
        let status = |capabilities: Option<Vec<String>>| {
            Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
        };
        let moved = Response::VaultMoved(chaveiro_proto::VaultMoved {
            item: "GitHub".into(),
            from: "home".into(),
            from_id: "47899195-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            to: "work".into(),
            to_id: "3f1c2a9e-0000-4000-8000-000000000000".into(),
            deleted_for_good: false,
            sync_problem: None,
            sync_problem_vaults: Vec::new(),
            merged: true,
        });

        let (result, sent, _, _) = converse_write(
            &command,
            &[unlocked(), status(Some(chaveiro_proto::capabilities())), moved],
        );
        assert!(
            result.unwrap().starts_with("Merged GitHub into the item 3f1c2a9e of the vault work."),
            "(merge answer): expected it said as a merge"
        );
        assert!(
            sent.contains(
                r#""into":"GitHub (work)","picks":[{"field":"password","keep":"source"},{"field":"field:pin","keep":"both"}]"#
            ),
            "(request): expected the item and the picks sent | received: {sent}"
        );

        // An agent that moves but does not list the preview would move it as a new item.
        let older = vec!["status".to_owned(), "vault-move".to_owned()];
        let (result, sent, _, _) = converse_write(&command, &[unlocked(), status(Some(older))]);
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with(
                "(vault move --into): expected an agent that lists vault-merge-preview | \
                 received: one that does not"
            ),
            "(older agent): received {error}"
        );
        assert!(!sent.contains("vault-move"), "(older agent): nothing sent | {sent}");
    }

    #[test]
    fn an_ssh_key_edit_types_its_notes_and_goes_only_to_an_agent_that_lists_it() {
        let command = Command::VaultEditItem {
            item: "deploy".into(),
            changes: ItemChanges::SshKey(chaveiro_proto::VaultSshKeyChanges {
                reset_policy: vec!["gate".into()],
                ..chaveiro_proto::VaultSshKeyChanges::default()
            }),
            asked: vec![AskedSecret::Notes],
            secrets_stdin: false,
        };
        let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
        let status = |capabilities: Option<Vec<String>>| {
            Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
        };

        let (sent, prompts, result) = write_typing(
            &command,
            &["rotated in December"],
            &[unlocked(), status(Some(chaveiro_proto::capabilities())), written("deploy", None)],
        );
        assert_eq!(result.unwrap(), "Saved the changes to deploy (3f1c2a9e).\n");
        assert_eq!(prompts.len(), 1, "(prompts): expected the notes alone | {prompts:?}");
        assert!(
            sent.contains(r#""request":"vault-edit-ssh-key""#)
                && sent.contains(r#""notes":"rotated in December""#)
                && sent.contains(r#""reset_policy":["gate"]"#),
            "(request): expected the typed notes and the reset | received: {sent}"
        );

        let older = vec!["status".to_owned(), "vault-edit-note".to_owned()];
        let (result, sent, _, _) = converse_write(&command, &[unlocked(), status(Some(older))]);
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with(
                "(--type ssh-key): expected an agent that lists vault-edit-ssh-key | received: \
                 one that does not"
            ),
            "(older agent): received {error}"
        );
        assert!(!sent.contains("vault-edit-ssh-key"), "(older agent): nothing sent | {sent}");
    }

    #[test]
    fn a_folder_is_sent_only_to_an_agent_that_lists_folders() {
        let command = Command::VaultEditItem {
            item: "Wifi".into(),
            changes: ItemChanges::Note(VaultNoteChanges {
                folder: Some("Home/Network".into()),
                ..VaultNoteChanges::default()
            }),
            asked: Vec::new(),
            secrets_stdin: false,
        };
        let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
        let status = |capabilities: Option<Vec<String>>| {
            Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
        };

        let (result, sent, _, _) = converse_write(
            &command,
            &[unlocked(), status(Some(chaveiro_proto::capabilities())), written("Wifi", None)],
        );
        assert!(result.is_ok(), "(agent listing folders): received {result:?}");
        assert!(
            sent.contains(r#""folder":"Home/Network""#),
            "(request): expected the folder sent | received: {sent}"
        );

        let older = vec!["status".to_owned(), "vault-edit-note".to_owned()];
        let (result, sent, _, _) = converse_write(&command, &[unlocked(), status(Some(older))]);
        let error = result.unwrap_err().to_string();
        assert!(
            error.starts_with(
                "(--folder): expected an agent that lists vault-folder | received: one that \
                 does not"
            ),
            "(older agent): received {error}"
        );
        assert!(!sent.contains("vault-edit-note"), "(older agent): nothing sent | {sent}");
    }

    #[test]
    fn vault_list_folder_keeps_the_items_of_a_group_and_those_below_it_or_those_in_none() {
        let item = |name: &str, folder: Option<&str>| VaultItem {
            name: name.into(),
            folder: folder.map(str::to_owned),
            ..sample_items().remove(0)
        };
        let items = vec![
            item("root", None),
            item("work", Some("Work")),
            item("server", Some("Work/Servers")),
            item("workshop", Some("Workshop")),
        ];
        let names = |folder: Option<&str>| -> Vec<String> {
            in_folder(items.clone(), folder).into_iter().map(|item| item.name).collect()
        };
        assert_eq!(names(None), ["root", "work", "server", "workshop"]);
        assert_eq!(names(Some("Work")), ["work", "server"]);
        assert_eq!(names(Some("/Work/Servers/")), ["server"]);
        assert_eq!(names(Some("")), ["root"]);
        assert!(names(Some("Home")).is_empty(), "(folder Home): expected no items");
    }

    /// Runs `command` with a user who types each of `typed` in turn when a hidden value is
    /// asked. Returns what the daemon was sent, the prompts shown, and the result.
    fn write_typing<'a>(
        command: impl Into<Typed<'a>>,
        typed: &[&str],
        responses: &[Response],
    ) -> (String, Vec<(String, String)>, Result<String, Failure>) {
        let Typed { command, json, vault } = command.into();
        let mut client = ScriptedDaemon::answering_each(responses);
        client.name_vault(vault.map(str::to_owned));
        let mut prompts = Vec::new();
        let mut typed = typed.iter();
        let result = write_to_vault(
            command,
            json,
            &mut client,
            &mut |_, _| Err("(test): expected no password read".to_owned()),
            &mut |_, prompt, what| {
                prompts.push((prompt.to_owned(), what.to_owned()));
                Ok(SecretText::new(typed.next().copied().unwrap_or_default().to_owned()))
            },
            &mut |_| {},
            None,
        )
        .map(|text| String::clone(&text));
        (String::from_utf8(client.into_inner().received).unwrap(), prompts, result)
    }

    #[test]
    fn without_a_terminal_each_secret_names_its_own_stdin_line() {
        for (secret, line) in [
            (AskedSecret::CardNumber, "number"),
            (AskedSecret::CardCode, "code"),
            (AskedSecret::IdentityField(IdentitySecret::Ssn), "identity ssn"),
            (AskedSecret::Notes, "notes"),
            (AskedSecret::HiddenField { name: "pin".into(), index: 0 }, "hidden-field pin"),
        ] {
            let error = read_asked(
                std::slice::from_ref(&secret),
                "Visa",
                &mut |_, _, _| Err("(terminal): expected one | received: none".to_owned()),
                &mut |_, _| panic!("(set): expected nothing typed"),
            )
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                format!(
                    "(terminal): expected one | received: none; a script gives it with \
                     --secrets-stdin with a line {line}=<value>"
                ),
                "({secret:?})"
            );
        }
    }

    #[test]
    fn bare_notes_are_typed_into_the_note() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let command = Command::VaultAddItem {
            item: NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
            asked: vec![AskedSecret::Notes],
            secrets_stdin: false,
            place: None,
        };

        let (sent, prompts, result) =
            write_typing(&command, &["pass: hunter2"], &[unlocked, written("Wifi", None)]);

        result.unwrap();
        assert_eq!(prompts, [("Notes for Wifi: ".to_owned(), "notes".to_owned())]);
        assert!(
            sent.contains(r#""request":"vault-create-note""#)
                && sent.contains(r#""notes":"pass: hunter2""#),
            "(request): expected the typed notes | received: {sent}"
        );
    }

    #[test]
    fn a_card_number_and_code_given_bare_are_typed_and_sent_with_the_card() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let command = Command::VaultAddItem {
            item: NewItem::Card(VaultCard {
                name: "Visa".into(),
                brand: Some("Visa".into()),
                ..VaultCard::default()
            }),
            asked: vec![AskedSecret::CardNumber, AskedSecret::CardCode],
            secrets_stdin: false,
            place: None,
        };

        let (sent, prompts, result) = write_typing(
            &command,
            &["4111111111111111", "737"],
            &[unlocked, written("Visa", None)],
        );

        assert_eq!(result.unwrap(), "Saved the new card Visa (3f1c2a9e).\n");
        assert_eq!(
            prompts,
            [
                ("Card number for Visa: ".to_owned(), "card number".to_owned()),
                ("Security code for Visa: ".to_owned(), "security code".to_owned()),
            ]
        );
        assert!(
            sent.contains(r#""request":"vault-create-card""#)
                && sent.contains(r#""number":"4111111111111111""#)
                && sent.contains(r#""code":"737""#),
            "(request): expected the typed values in the card | received: {sent}"
        );
    }

    #[test]
    fn an_identity_secret_named_alone_is_typed_into_its_field() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let command = Command::VaultEditItem {
            item: "Ana".into(),
            changes: ItemChanges::Identity(Box::default()),
            asked: vec![AskedSecret::IdentityField(IdentitySecret::PassportNumber)],
            secrets_stdin: false,
        };

        let (sent, prompts, result) =
            write_typing(&command, &["X1234567"], &[unlocked, written("Ana", None)]);

        assert_eq!(result.unwrap(), "Saved the changes to Ana (3f1c2a9e).\n");
        assert_eq!(
            prompts,
            [("Passport number for Ana: ".to_owned(), "passport number".to_owned())]
        );
        assert!(
            sent.contains(r#""request":"vault-edit-identity""#)
                && sent.contains(r#""passport_number":"X1234567""#),
            "(request): expected the passport number in the changes | received: {sent}"
        );
    }

    #[test]
    fn a_note_edit_types_its_hidden_field_and_a_restore_names_the_item() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let pending = VaultCustomField {
            name: "pin".into(),
            value: SecretText::new(String::new()),
            hidden: Some(true),
            kind: None,
        };
        let edit = Command::VaultEditItem {
            item: "Wifi".into(),
            changes: ItemChanges::Note(VaultNoteChanges {
                fields: vec![pending],
                ..VaultNoteChanges::default()
            }),
            asked: vec![AskedSecret::HiddenField { name: "pin".into(), index: 0 }],
            secrets_stdin: false,
        };
        let (sent, _, result) =
            write_typing(&edit, &["4321"], &[unlocked.clone(), written("Wifi", None)]);
        result.unwrap();
        assert!(
            sent.contains(r#""request":"vault-edit-note""#)
                && sent.contains(r#"{"name":"pin","value":"4321","hidden":true}"#),
            "(request): expected the typed field | received: {sent}"
        );

        let restore = Command::VaultRestore { item: "Wifi".into() };
        let (sent, prompts, result) =
            write_typing(&restore, &[], &[unlocked, written("Wifi", None)]);
        assert_eq!(result.unwrap(), "Brought Wifi (3f1c2a9e) back from the trash.\n");
        assert!(prompts.is_empty(), "(vault restore): expected nothing typed | {prompts:?}");
        assert!(
            sent.ends_with("{\"version\":1,\"request\":\"vault-restore\",\"item\":\"Wifi\"}\n"),
            "received: {sent}"
        );
    }

    fn written(item: &str, sync_problem: Option<&str>) -> Response {
        Response::VaultWritten(VaultWritten {
            item: item.into(),
            item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            sync_problem: sync_problem.map(str::to_owned),
            deleted_for_good: false,
        })
    }

    fn add_mail(password: PasswordSource) -> Command {
        Command::VaultAdd {
            login: VaultLogin { name: "Mail".into(), ..VaultLogin::default() },
            password,
            asked: Vec::new(),
            secrets_stdin: false,
            place: None,
        }
    }

    #[test]
    fn vault_add_reads_the_password_then_says_where_to_approve_and_what_was_saved() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, notices, asked) =
            converse_write(&add_mail(PasswordSource::Prompt), &[unlocked, written("Mail", None)]);

        assert_eq!(result.unwrap(), "Saved the new login Mail (3f1c2a9e).\n");
        assert_eq!(asked, [(PasswordSource::Prompt, "Mail".to_owned())]);
        assert_eq!(notices, [write_notice()]);
        assert!(sent.contains(r#""request":"vault-create-login""#), "received: {sent}");
        assert!(sent.contains(r#""password":"correct horse""#), "received: {sent}");
    }

    /// Without the name a copied command acts on the default vault.
    #[test]
    fn a_hint_about_the_vault_the_user_chose_names_it() {
        let vault = |state| Response::Vault(sample_vault(state));
        let unlocked = || vault(VaultState::Unlocked);
        let refused = |error| [vault(VaultState::LoggedOut), Response::Error(error)];
        let login = Command::VaultLogin { email: None, accept_kdf_change: false };
        let add = add_mail(PasswordSource::Prompt);
        let remove = Command::VaultRm { item: "GitHub".into() };
        let sso = ControlError::new(ErrorCode::Failed, "SSO sign-in is required")
            .with_reason(chaveiro_proto::sso_required_reason(Some("acme")));
        let weaker = ControlError::new(ErrorCode::KdfChanged, "PBKDF2 5000");
        let change_key = Command::VaultKeepassChangeKey {
            key_file: None,
            remove_key_file: false,
            keep_password: false,
        };
        let key_changed = Response::KeepassKeyChanged(chaveiro_proto::KeepassKeyChanged {
            path: "work.kdbx".into(),
            password_changed: true,
            key_file: None,
            key_file_changed: false,
            key_file_created: false,
            quick_unlock_turned_off: true,
            vault_locked: true,
            old_copies: None,
        });
        let wrote = |responses: &[Response], command| converse_write(in_work(command), responses).0;
        let asked = |responses: &[Response], command| converse(in_work(command), responses).0;
        for (result, hints) in [
            (wrote(&[vault(VaultState::Locked)], &add), &["unlock"][..]),
            (wrote(&[vault(VaultState::LoggedOut)], &add), &["login"]),
            (
                wrote(&[unlocked(), written("GitHub", Some("offline"))], &remove),
                &["restore 3f1c2a9e", "sync"],
            ),
            (asked(&[vault(VaultState::Locked)], &login), &["unlock"]),
            (asked(&refused(sso), &login), &["login --sso acme"]),
            (asked(&refused(weaker), &login), &["login --accept-kdf-change"]),
            (asked(&[key_changed], &change_key), &["quick-unlock enable", "unlock"]),
        ] {
            let text = result.unwrap_or_else(|failure| failure.to_string());
            for hint in hints {
                let expected = format!("`chaveiro vault {hint} --vault work`");
                assert!(text.contains(&expected), "expected {expected} | received: {text}");
            }
        }
    }

    #[test]
    fn a_vault_that_is_not_unlocked_is_written_to_by_nobody_and_no_password_is_typed() {
        for (state, advice) in [
            (VaultState::Locked, "`chaveiro vault unlock` first"),
            (VaultState::LoggedOut, "`chaveiro vault login` first"),
        ] {
            let vault = Response::Vault(sample_vault(state));
            let (result, sent, _, asked) =
                converse_write(&add_mail(PasswordSource::Prompt), &[vault]);
            let failure = result.unwrap_err();
            assert!(matches!(failure, Failure::VaultNotReady(_)), "received: {failure:?}");
            assert_eq!(
                failure.to_string(),
                format!(
                    "(vault add): expected an unlocked vault | received: {}; {advice}",
                    if state == VaultState::Locked { "locked" } else { "logged out" }
                )
            );
            assert!(asked.is_empty(), "({state:?}): expected no password read");
            assert!(!sent.contains("vault-create-login"), "received: {sent}");
        }
    }

    #[test]
    fn a_generated_password_is_sent_and_never_printed() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let edit = Command::VaultEdit {
            item: "GitHub".into(),
            changes: VaultLoginChanges::default(),
            password: Some(PasswordSource::Generate(PasswordRules {
                length: 24,
                ..PasswordRules::default()
            })),
            asked: Vec::new(),
            secrets_stdin: false,
        };

        let (result, sent, _, asked) = converse_write(&edit, &[unlocked, written("GitHub", None)]);

        let text = result.unwrap();
        assert_eq!(
            text,
            "Saved the changes to GitHub (3f1c2a9e). Its password was generated: `chaveiro \
             vault get 3f1c2a9e` prints it.\n"
        );
        assert!(asked.is_empty(), "(generated): expected no password read");
        let line = sent.lines().find(|line| line.contains("vault-edit-login")).unwrap();
        let request: serde_json::Value = serde_json::from_str(line).unwrap();
        let password = request["changes"]["password"].as_str().unwrap_or_default();
        assert_eq!(password.len(), 24, "(generated password): expected 24 characters");
        assert!(!text.contains(password));
    }

    #[test]
    fn vault_rm_says_where_the_item_went_and_a_sync_that_lagged() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let rm = Command::VaultRm { item: "GitHub".into() };

        let (result, sent, _, asked) =
            converse_write(&rm, &[unlocked.clone(), written("GitHub", Some("(sync): offline"))]);

        assert_eq!(
            result.unwrap(),
            "Moved GitHub (3f1c2a9e) to the trash; `chaveiro vault restore 3f1c2a9e` brings it \
             back.\nThe server has \
             it, but this device does not show it yet: (sync): offline. `chaveiro vault sync` \
             brings it.\n"
        );
        assert!(asked.is_empty());
        assert!(sent.contains(r#""request":"vault-trash","item":"GitHub""#), "received: {sent}");

        let json = Command::VaultRm { item: "GitHub".into() };
        let (result, _, _, _) =
            converse_write(in_json(&json), &[unlocked, written("GitHub", None)]);
        let printed: serde_json::Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(printed["item_id"], "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60");
    }

    #[test]
    fn an_organization_item_is_sent_only_to_an_agent_that_knows_the_request() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let status = |capabilities| {
            Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
        };
        let command = Command::VaultAddItem {
            item: NewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
            asked: Vec::new(),
            secrets_stdin: false,
            place: Some(ItemPlace { organization: "Acme".into(), collections: vec!["Ops".into()] }),
        };

        let knows = status(Some(chaveiro_proto::capabilities()));
        let responses = [unlocked.clone(), knows, written("Wifi", None)];
        let (result, sent, _, _) = converse_write(&command, &responses);

        assert!(result.is_ok(), "received: {result:?}");
        let expected = "\"request\":\"vault-create-in-collections\",\"organization\":\"Acme\",\
                        \"collections\":[\"Ops\"],\"item\":{\"type\":\"note\"";
        assert!(sent.contains(expected), "(sent): expected {expected} | received: {sent}");

        let older = chaveiro_proto::capabilities()
            .into_iter()
            .filter(|name| name != "vault-create-in-collections")
            .collect();
        let responses = [unlocked, status(Some(older))];
        let (result, sent, _, _) = converse_write(&command, &responses);
        assert!(matches!(result, Err(Failure::OlderAgent(_))), "received: {result:?}");
        assert!(!sent.contains("Wifi"), "(older agent): expected no item sent | received: {sent}");
    }

    #[test]
    fn a_write_an_older_agent_does_not_know_says_to_restart_it() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let unknown = Response::Error(ControlError::new(
            ErrorCode::UnknownRequest,
            "(request): expected a request this daemon knows | received: \"vault-trash\"",
        ));
        let rm = Command::VaultRm { item: "GitHub".into() };
        let (result, _, _, _) = converse_write(&rm, &[unlocked, unknown]);
        assert!(matches!(result, Err(Failure::OlderAgent(_))), "received: {result:?}");
    }

    /// The passphrase of the encrypted fixture keys.
    const FIXTURE_PASSPHRASE: &str = "correct horse battery staple";

    /// A private copy of a fixture key, readable by its owner only. The checkout's own mode
    /// is not to be relied on: a tree on a Windows drive under WSL shows every file as 0777,
    /// which `ssh import` rightly refuses. One directory per process and thread keeps the
    /// path the same within a test and the copies of parallel tests apart. A name with no
    /// fixture behind it stays missing in the copy too.
    fn fixture_path(name: &str) -> String {
        let fixture =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures").join(name);
        let directory = std::env::temp_dir().join(format!(
            "chaveiro-cli-fixtures-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let copy = directory.join(name);
        if !fixture.exists() {
            return copy.display().to_string();
        }
        std::fs::copy(fixture, &copy).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        copy.display().to_string()
    }

    fn key_created(item: &str, sync_problem: Option<&str>) -> Response {
        Response::VaultSshKeyCreated(chaveiro_proto::VaultSshKeyCreated {
            item: item.into(),
            item_id: "3f1c2a9e-77aa-4c3e-9b0e-1d2c3b4a5f60".into(),
            public_key:
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtN3knaqS2yUOzTVnplbwOSc3uUmzcPBhy63wrecRcE"
                    .into(),
            fingerprint: "SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8".into(),
            algorithm: "ED25519".into(),
            sync_problem: sync_problem.map(str::to_owned),
            served: sync_problem.is_none(),
            not_served: sync_problem.map(|problem| format!("the sync failed: {problem}")),
        })
    }

    #[test]
    fn a_key_the_agent_does_not_serve_is_never_said_served_and_says_why() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();
        let Response::VaultSshKeyCreated(mut shadowed) = key_created("laptop", None) else {
            unreachable!()
        };
        shadowed.served = false;
        shadowed.not_served =
            Some("it is the key of \"work\", which the agent serves instead".into());

        let (result, _, _, _) =
            converse_new_key(&new, &[unlocked, Response::VaultSshKeyCreated(shadowed)], "");

        let text = result.unwrap();
        assert!(!text.contains("serves it now"), "received: {text}");
        assert!(
            text.contains(
                "The agent does not serve it: it is the key of \"work\", which the agent serves \
                 instead. Its public key:\n"
            ),
            "received: {text}"
        );
    }

    fn import(file: &str, name: Option<&str>) -> Command {
        Command::SshImport {
            file: fixture_path(file),
            name: name.map(str::to_owned),
            notes: None,
            favorite: false,
            policy: chaveiro_proto::VaultSshKeyPolicy::default(),
            folder: None,
        }
    }

    /// `ssh new` or `ssh import` with `--folder Work/Servers`, and the status of an agent
    /// that lists `capabilities`.
    fn new_key_in_folder_commands() -> [Command; 2] {
        let new =
            crate::cli::parse(["ssh", "new", "laptop", "--folder", "Work/Servers"].map(Into::into))
                .unwrap();
        let import = Command::SshImport {
            file: fixture_path("id_ed25519_plain"),
            name: None,
            notes: None,
            favorite: false,
            policy: chaveiro_proto::VaultSshKeyPolicy::default(),
            folder: Some("Work/Servers".into()),
        };
        [new, import]
    }

    #[test]
    fn a_new_keys_folder_is_sent_to_an_agent_that_lists_it() {
        for command in new_key_in_folder_commands() {
            let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
            let status = Response::Status(Box::new(DaemonStatus {
                capabilities: Some(chaveiro_proto::capabilities()),
                ..sample_status()
            }));

            let (result, sent, _, _) =
                converse_new_key(&command, &[unlocked, status, key_created("laptop", None)], "");

            assert!(result.is_ok(), "({command:?}): received {result:?}");
            assert!(
                sent.contains(r#""folder":"Work/Servers""#),
                "({command:?}): expected the folder sent | received: {sent}"
            );
        }
    }

    #[test]
    fn a_new_keys_folder_is_not_sent_to_an_agent_that_does_not_list_it() {
        // An agent with `vault-folder` files what `vault add` and `vault edit` write, but
        // saves a new key in no folder.
        let without_the_feature: Vec<String> = chaveiro_proto::capabilities()
            .into_iter()
            .filter(|name| name != capability::NEW_KEY_FOLDER)
            .collect();
        assert!(
            without_the_feature.iter().any(|name| name == capability::FOLDER),
            "(agent under test): expected one that lists {}",
            capability::FOLDER
        );
        for command in new_key_in_folder_commands() {
            for capabilities in [Some(without_the_feature.clone()), None] {
                let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
                let status = Response::Status(Box::new(DaemonStatus {
                    capabilities: capabilities.clone(),
                    ..sample_status()
                }));

                // An import would ask for no passphrase here: the fixture has none.
                let (result, sent, _, prompts) =
                    converse_new_key(&command, &[unlocked, status], "");

                let error = result.unwrap_err().to_string();
                assert!(
                    error.starts_with(
                        "(--folder): expected an agent that lists vault-new-key-folder | \
                         received: one that does not"
                    ),
                    "(agent listing {capabilities:?}): received {error}"
                );
                assert!(
                    !sent.contains("vault-create-ssh-key") && prompts.is_empty(),
                    "(agent listing {capabilities:?}): expected nothing sent | received: {sent}"
                );
            }
        }
    }

    #[test]
    fn a_new_key_without_a_folder_asks_the_agent_nothing_about_folders() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let new = crate::cli::parse(["ssh", "new", "laptop"].map(Into::into)).unwrap();

        let (result, sent, _, _) =
            converse_new_key(&new, &[unlocked, key_created("laptop", None)], "");

        assert!(result.is_ok(), "received {result:?}");
        assert!(
            !sent.contains(r#""request":"status""#) && !sent.contains("folder"),
            "(no folder): expected no status request and no folder | received: {sent}"
        );
    }

    /// Runs `ssh new` or `ssh import` `command` against a daemon that gives `responses`,
    /// with a user who types `typed` when asked for a passphrase. Returns the result, what
    /// the daemon was sent, what the user was told, and the prompts the user saw.
    fn converse_new_key(
        command: &Command,
        responses: &[Response],
        typed: &str,
    ) -> (Result<String, Failure>, String, Vec<String>, Vec<String>) {
        let mut client = ScriptedDaemon::answering_each(responses);
        let (mut notices, mut prompts) = (Vec::new(), Vec::new());
        let result = create_ssh_key(
            command,
            false,
            &mut client,
            &mut |prompt, _| {
                prompts.push(prompt.to_owned());
                Ok(SecretText::new(typed.to_owned()))
            },
            &mut |text| notices.push(text.to_owned()),
            None,
        )
        .map(|text| String::clone(&text));
        (result, String::from_utf8(client.into_inner().received).unwrap(), notices, prompts)
    }

    #[test]
    fn ssh_new_sends_the_key_to_make_and_prints_the_public_key_it_got() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let new =
            crate::cli::parse(["ssh", "new", "laptop", "--gate", "none"].map(Into::into)).unwrap();

        let (result, sent, notices, prompts) =
            converse_new_key(&new, &[unlocked.clone(), key_created("laptop", None)], "");

        assert_eq!(
            result.unwrap(),
            "Saved the new ED25519 key laptop (3f1c2a9e), \
             SHA256:wF2yUDHG2QJXiXNE3m/bLs8Mq3a6DL7XL3pfPyUFhw8.\nThe agent serves it now. Its \
             public key:\nssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIGtN3knaqS2yUOzTVnplbwOSc3uUmzcPBhy63wrecRcE\n"
        );
        assert!(prompts.is_empty());
        assert_eq!(notices, [new_key_notice()]);
        assert!(
            sent.contains(
                r#""request":"vault-create-ssh-key","key":{"name":"laptop","material":{"generate":{"algorithm":"ed25519"}}"#
            ) && sent.contains(r#""policy":{"gate":"none"}"#),
            "(request): expected the key to generate and its policy | received: {sent}"
        );

        let lagging = key_created("laptop", Some("(sync): offline"));
        let (result, _, _, _) = converse_new_key(&new, &[unlocked, lagging], "");
        assert!(
            result.unwrap().contains(
                "this device does not show it yet: (sync): offline. `chaveiro vault sync` brings \
                 it, and the agent serves it then."
            ),
            "(lagging sync): expected the advice to sync"
        );
    }

    #[test]
    fn ssh_import_decrypts_the_file_here_and_sends_the_key_unencrypted_under_its_comment() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));

        let (result, sent, _, prompts) = converse_new_key(
            &import("id_ed25519", None),
            &[unlocked.clone(), key_created("fixture ed25519", None)],
            FIXTURE_PASSPHRASE,
        );

        result.unwrap();
        assert_eq!(prompts, [format!("Passphrase for {}: ", fixture_path("id_ed25519"))]);
        let line = sent.lines().find(|line| line.contains("vault-create-ssh-key")).unwrap();
        let request: serde_json::Value = serde_json::from_str(line).unwrap();
        assert_eq!(request["key"]["name"], "fixture ed25519");
        let private_key = request["key"]["material"]["import"]["private_key"].as_str().unwrap();
        // Decrypted: the vault stores the key without a passphrase of its own.
        let decrypted = NewKey::from_openssh_text(private_key).unwrap();
        assert_eq!(
            decrypted.public_key(),
            std::fs::read_to_string(fixture_path("id_ed25519.pub")).unwrap().trim()
        );
        assert!(!sent.contains(FIXTURE_PASSPHRASE), "(request): expected no passphrase sent");

        // An unencrypted file asks nothing; --name wins over the comment.
        let (result, sent, _, prompts) = converse_new_key(
            &import("id_ed25519_plain", Some("work")),
            &[unlocked, key_created("work", None)],
            "",
        );
        result.unwrap();
        assert!(prompts.is_empty());
        assert!(sent.contains(r#""name":"work""#), "received: {sent}");
    }

    #[test]
    fn a_key_file_that_cannot_be_read_or_decrypted_sends_nothing() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let file = fixture_path("id_ed25519");

        let (result, sent, _, _) =
            converse_new_key(&import("id_ed25519", None), std::slice::from_ref(&unlocked), "wrong");
        let failure = result.unwrap_err();
        assert_eq!(
            failure.to_string(),
            format!(
                "(ssh import {file}): expected the passphrase of the key | received: one that \
                 does not decrypt it; nothing was sent"
            )
        );
        assert!(!sent.contains("vault-create-ssh-key") && !failure.to_string().contains("wrong"));

        let (result, _, _, prompts) =
            converse_new_key(&import("missing_key", None), &[unlocked], "");
        let message = result.unwrap_err().to_string();
        assert!(
            message.starts_with(&format!(
                "(ssh import {}) (key file): expected a readable file at",
                fixture_path("missing_key")
            )),
            "received: {message}"
        );
        assert!(prompts.is_empty());

        // A locked vault is reported before any passphrase is typed.
        let locked = Response::Vault(sample_vault(VaultState::Locked));
        let (result, _, _, prompts) = converse_new_key(&import("id_ed25519", None), &[locked], "");
        assert!(matches!(result, Err(Failure::VaultNotReady(_))), "received: {result:?}");
        assert!(prompts.is_empty());
    }

    #[test]
    fn importing_a_security_key_file_points_to_the_configuration_entry_that_serves_it() {
        let words = unreadable_import_words("id_ed25519_sk", &KeyError::SecurityKey);
        assert!(
            words.starts_with(
                "(ssh import id_ed25519_sk) (private key): expected a key the agent signs with"
            ) && words.ends_with(
                "add a [keys.<name>] entry with source = \"security-key\" and path = \
                     \"id_ed25519_sk\" to the configuration"
            ),
            "(security key file): expected the refusal and the entry to add | received: {words}"
        );
        let other = unreadable_import_words("id_x", &KeyError::Unencrypted);
        assert!(
            !other.contains("security-key"),
            "(another read failure): expected no hint | received: {other}"
        );
    }

    #[test]
    fn an_imported_key_without_a_comment_is_named_after_its_file() {
        let key = NewKey::from_openssh_text(
            &std::fs::read_to_string(fixture_path("id_ed25519_plain")).unwrap(),
        )
        .unwrap();
        assert_eq!(imported_key_name("keys/id_work.key", &key), "fixture unencrypted");
        let generated =
            NewKey::generate(chaveiro_ssh::new_key::NewKeyAlgorithm::Ed25519, &mut test_rng())
                .unwrap();
        assert_eq!(imported_key_name("keys/id_work.key", &generated), "id_work");
    }

    fn test_rng() -> impl rand_core::CryptoRng {
        rand_core::UnwrapErr(getrandom::SysRng)
    }

    #[test]
    fn generated_passwords_follow_the_rules_and_impossible_rules_say_why() {
        let rules = PasswordRules { length: 32, symbols: false, ..PasswordRules::default() };
        let password = generate_password(&rules).unwrap();
        assert_eq!(password.len(), 32);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()), "(no symbols)");
        let short = PasswordRules { length: 2, ..PasswordRules::default() };
        assert_eq!(
            generate_password(&short).unwrap_err().to_string(),
            "(password length): expected 4 to 128, one character per chosen class at least | \
             received: 2"
        );
        assert_eq!(&*secret_line("abc"), "abc\n");
    }

    #[test]
    fn the_notices_before_a_dialog_follow_the_language() {
        type Notice = fn() -> &'static str;
        let notices: [(&str, Notice); 7] = [
            ("unlock", unlock_notice),
            ("login", login_notice),
            ("reload", reload_notice),
            ("api key login", api_key_login_notice),
            ("write", write_notice),
            ("new key", new_key_notice),
            ("quick unlock", quick_unlock_notice),
        ];
        for (name, notice) in notices {
            let english = with_language(Language::English, notice);
            assert!(!english.is_empty(), "(notice {name}): expected a sentence in English");
            for language in Language::ALL {
                let text = with_language(language, notice);
                assert!(
                    language == Language::English || text != english,
                    "(notice {name}, {tag}): expected words that differ from English | received: {text:?}",
                    tag = language.tag()
                );
            }
        }
        assert_eq!(
            with_language(Language::BrazilianPortuguese, unlock_notice),
            "Digite a senha mestra no diálogo do chaveiro."
        );
    }

    #[test]
    fn a_refusal_of_the_agent_keeps_its_words_and_the_advice_follows_the_language() {
        let failure = Failure::OlderAgent(ControlError::new(
            ErrorCode::UnknownRequest,
            "(control): expected a newer agent | received: v1".to_owned(),
        ));
        let english = with_language(Language::English, || failure.to_string());
        let portuguese = with_language(Language::BrazilianPortuguese, || failure.to_string());
        assert!(
            english.starts_with(
                "(control): expected a newer agent | received: v1\nThe agent is older"
            ),
            "(English): expected the refusal then the advice | received: {english}"
        );
        assert!(
            portuguese.starts_with(
                "(control): expected a newer agent | received: v1\nO agente é mais antigo"
            ),
            "(pt-BR): expected the same refusal then the advice in Portuguese | received: {portuguese}"
        );
    }

    #[test]
    fn the_code_that_is_about_to_expire_counts_seconds_in_the_plural_of_each_language() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let get = Command::VaultGet {
            item: "GitHub".into(),
            field: "totp".into(),
            copy: false,
            show: false,
            previous: None,
        };
        let counts = [(1, "mais 1 segundo."), (2, "mais 2 segundos."), (30, "mais 30 segundos.")];
        for (seconds, expected) in counts {
            let code = sample_field("totp", "492039", Some(seconds));
            let (_, _, notices) = with_language(Language::BrazilianPortuguese, || {
                converse(&get, &[unlocked.clone(), code])
            });
            assert!(
                notices.iter().any(|notice| notice.ends_with(expected)),
                "(seconds {seconds}): expected a notice ending in {expected:?} | received: {notices:?}"
            );
        }
    }

    #[test]
    fn what_vault_get_prints_as_json_is_the_same_in_each_language() {
        let unlocked = Response::Vault(sample_vault(VaultState::Unlocked));
        let get = Command::VaultGet {
            item: "GitHub".into(),
            field: "totp".into(),
            copy: false,
            show: false,
            previous: None,
        };
        let printed = |language| {
            let code = sample_field("totp", "492039", Some(17));
            with_language(language, || {
                converse(in_json(&get), &[unlocked.clone(), code]).0.unwrap()
            })
        };
        let english = printed(Language::English);
        assert!(english.contains("\"seconds_remaining\": 17"), "received: {english}");
        for language in Language::ALL {
            assert_eq!(
                printed(language),
                english,
                "(vault get --json, {tag}): expected the English bytes | received different",
                tag = language.tag()
            );
        }
    }

    #[test]
    fn an_import_is_previewed_first_and_sends_no_write_when_it_would_add_nothing() {
        let file = std::env::temp_dir().join("chaveiro-import-run.csv");
        let command = Command::VaultImport {
            file: file.to_string_lossy().into_owned(),
            format: chaveiro_proto::VaultImportFormat::Csv,
            columns: Vec::new(),
            duplicates: false,
            dry_run: false,
        };
        let unlocked = || Response::Vault(sample_vault(VaultState::Unlocked));
        let report = |logins, imported| {
            Response::VaultImport(chaveiro_proto::VaultImportReport {
                vault: "default".into(),
                counts: chaveiro_proto::TransferCounts {
                    logins,
                    ..chaveiro_proto::TransferCounts::default()
                },
                imported,
                ..chaveiro_proto::VaultImportReport::default()
            })
        };

        let (written, sent, notices, _) =
            converse_write(&command, &[unlocked(), report(2, false), report(2, true)]);
        let (nothing, sent_for_nothing, ..) =
            converse_write(&command, &[unlocked(), report(0, false)]);

        assert!(written.unwrap().starts_with("Imported 2 items into the vault default."));
        assert!(notices.iter().any(|notice| notice.contains("logins: 2")), "{notices:?}");
        // The first request asks whether the vault is unlocked.
        let lines: Vec<&str> = sent.lines().skip(1).collect();
        assert!(
            lines.len() == 2
                && lines[0].contains("\"dry_run\":true")
                && !lines[1].contains("dry_run"),
            "(requests): expected a preview, then the write | received: {sent}"
        );
        assert!(nothing.unwrap().contains("Vault default"));
        assert_eq!(sent_for_nothing.lines().count(), 2, "{sent_for_nothing}");
    }

    #[test]
    fn an_export_sends_an_absolute_path_and_prints_what_the_file_holds() {
        let file = std::env::temp_dir().join("chaveiro-export-run.json");
        let command = Command::VaultExport {
            file: file.to_string_lossy().into_owned(),
            format: chaveiro_proto::VaultExportFormat::BitwardenJson,
            unencrypted: true,
        };
        let report = Response::VaultExport(chaveiro_proto::VaultExportReport {
            vault: "default".into(),
            file: "out.json".into(),
            counts: chaveiro_proto::TransferCounts {
                logins: 2,
                ..chaveiro_proto::TransferCounts::default()
            },
            left_out: Vec::new(),
        });

        let (result, sent, notices) = converse(&command, &[report]);

        assert_eq!(
            result.unwrap(),
            "Wrote 2 items of the vault default to out.json.\n  logins: 2\n\
             The file is not encrypted: delete it once you have used it.\n"
        );
        assert!(
            sent.contains("\"request\":\"vault-export\"") && sent.contains("\"unencrypted\":true")
        );
        assert_eq!(notices, [export_notice(true)]);
    }

    #[test]
    fn a_released_attachment_is_saved_where_output_says() {
        let directory = std::env::temp_dir().join(format!("chaveiro-save-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let output = directory.join("saved.bin").to_str().unwrap().to_owned();
        let field = VaultFieldValue {
            item: "GitHub".into(),
            item_id: "a1".into(),
            field: "attachment".into(),
            value: chaveiro_proto::SecretText::new("AP9jb2Rlcw==".to_owned()),
            seconds_remaining: None,
        };

        let said = save_attachment(&output, false, &field).unwrap();

        assert_eq!(std::fs::read(&output).unwrap(), b"\x00\xffcodes");
        assert!(said.starts_with("Saved 7 bytes to "), "received: {said}");
        let refused = save_attachment(&output, false, &field).unwrap_err().to_string();
        assert!(refused.contains("--force overwrites"), "received: {refused}");
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
