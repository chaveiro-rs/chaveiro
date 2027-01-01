// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the vault: fields and attachments released, and the items listed.

use std::fmt;
use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chaveiro_core::secret::SecretBytes;
use chaveiro_i18n::{tr, trn};
use chaveiro_proto::{
    CallError, Client, NO_LOGIN_REASON, Request, Response, VaultCredential, VaultCredentialQuery,
    VaultFieldValue, VaultItem, VaultRunField,
};
use serde::ser::{Serialize, SerializeMap, Serializer};
use zeroize::Zeroizing;

use super::vault_access::announce_a_locked_vault;
use super::{Failure, TerminalAnswerer, secret_line, send};
use crate::cli::Command;

/// How long the code of a one-time field stays good, as the notice after `vault get`.
pub(super) fn code_lifetime_notice(seconds: u32) -> String {
    trn!(
        "The code is good for {seconds} more second.",
        "The code is good for {seconds} more seconds.",
        u64::from(seconds),
        seconds = seconds
    )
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
pub(super) fn value_line(field: &ReleasedField) -> Zeroizing<String> {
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
/// cannot be made, as [`pretty_json`](super::pretty_json) is.
pub(super) fn released_field_json(field: &ReleasedField) -> Zeroizing<String> {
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
/// [`execute`](super::execute).
pub fn fetch_field_to_copy<S: Read + Write + Sync>(
    command: &Command,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<FieldToCopy, Failure> {
    let Command::VaultGet { item, field, copy: true, previous, .. } = command else {
        return Err(Failure::NotForTheDaemon);
    };
    let vault = announce_a_locked_vault(client, notice, terminal.is_some())?;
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
/// As [`execute`](super::execute).
pub fn fetch_fields_for_program<S: Read + Write + Sync>(
    program: String,
    fields: Vec<VaultRunField>,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Vec<VaultFieldValue>, Failure> {
    announce_a_locked_vault(client, notice, terminal.is_some())?;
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
/// As [`execute`](super::execute).
pub fn fetch_git_credential<S: Read + Write + Sync>(
    query: VaultCredentialQuery,
    client: &mut Client<S>,
    notice: &mut dyn FnMut(&str),
    terminal: Option<TerminalAnswerer<'_, S>>,
) -> Result<Option<VaultCredential>, Failure> {
    announce_a_locked_vault(client, notice, terminal.is_some())?;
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

/// The request that releases `field` of `item`, or entry `previous` of its password
/// history.
pub(super) fn release_request(item: &str, field: &str, previous: Option<u32>) -> Request {
    let (item, field) = (item.to_owned(), field.to_owned());
    match previous {
        Some(number) => Request::VaultHistoryPassword { item, number, prompt: true },
        None => Request::VaultGet { item, field, prompt: true },
    }
}

/// The items `vault list --folder` shows: those in `folder` or a folder under it, as a
/// KeePass group path names them (`Work` takes `Work/Servers`), or for an empty `folder`
/// those in none. Every item for `None`. The daemon lists them all; the filter is the
/// command's, so it works with a daemon of any version.
pub(super) fn in_folder(items: Vec<VaultItem>, folder: Option<&str>) -> Vec<VaultItem> {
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
pub(super) fn save_attachment(
    output: &str,
    force: bool,
    field: &VaultFieldValue,
) -> Result<String, Failure> {
    let content = Zeroizing::new(BASE64.decode(field.value.expose()).map_err(|error| {
        Failure::FileName(format!(
            "(attachment): expected base64 from the agent | received: {error}"
        ))
    })?);
    crate::attachment::write_private(output, &content, force).map_err(Failure::FileName)?;
    Ok(format!("{}\n", tr!("Saved {size} bytes to {path}", size = content.len(), path = output)))
}

#[cfg(test)]
mod tests;
