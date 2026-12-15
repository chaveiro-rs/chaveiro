// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings of a KeePass database, shown and changed over the control channel:
//! `vault-keepass-settings` and `vault-keepass-settings-set`.
//!
//! A change goes through the same write path as any item's: the vault has to be unlocked and
//! writable, the user is asked in a dialog that lists each setting with its value before and
//! after, and the save meets another program's save by the editor's rule (a setting they
//! changed to something else is a conflict). What the dialog showed is what is written: the
//! write is refused when the settings differ from the ones shown when it lands.
//!
//! The key derivation is the one setting that decides what a guess at the master password
//! costs, so a change that makes it cheaper asks for the master password in the dialog,
//! re-derived and compared by the daemon as for a change of the SSH key policy, where a
//! raise is a click. [`kdf_loosens`] is that rule.
//!
//! A value is checked before anybody is asked, against the limits chaveiro itself accepts
//! when it opens a file ([`KdfLimits::FILE`]), so the file it writes is one it reads back; the
//! documentation of the command states them. Nothing here carries a secret: the settings
//! hold none, and the audit record names the settings changed, never a value.

use chaveiro_core::audit::{AuditEvent, AuditOutcome, AuditSink};
use chaveiro_core::kdf::{Argon2Variant, KdfCost, KdfLimits};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{
    ControlError, ErrorCode, KeepassSettings, KeepassSettingsChanged, KeepassSettingsChanges,
    VaultKind,
};

use super::commands::{logged_out, open_vault, unlock};
use super::folders::{ambiguous, name_matches};
use super::items::Refusal;
use super::write::{Target, approve_about, check_unlocked, write_event, write_failure};
use super::{
    BinFolder, CheckedWriteError, DatabaseSettings, FolderListing, PlannedWrite, SettingsWrite,
    VaultState, WriteError,
};
use crate::daemon::{DaemonState, OpenVault};

/// The command's words, for the messages that say what was asked.
const OPERATION: &str = "vault keepass settings";

/// The most earlier versions an entry may be told to keep. KeePass offers no more than a few
/// hundred; a bigger number is a mistake or an attempt to make every save slow.
pub(crate) const MAX_HISTORY_ITEMS: i64 = 100_000;

/// The most bytes of earlier versions an entry may be told to keep: 1 GiB.
pub(crate) const MAX_HISTORY_BYTES: i64 = 1024 * 1024 * 1024;

const BYTES_PER_MIB: i64 = 1024 * 1024;
const KIB_PER_MIB: u64 = 1024;

/// KeePassXC's Argon2 defaults for a new database: what a move from AES-KDF has to reach to
/// count as a raise, and what `--kdf-defaults` and a move to Argon2 start from.
const KEEPASSXC_DEFAULT_PASSES: u64 = 10;
const KEEPASSXC_DEFAULT_MEMORY_KIB: u64 = 64 * KIB_PER_MIB;
const KEEPASSXC_DEFAULT_LANES: u64 = 2;

/// Whether `new` makes a guess at the master password cheaper than `old` does: less
/// memory, fewer passes or fewer lanes, Argon2d for Argon2id, AES-KDF for Argon2, or fewer
/// AES-KDF rounds. A change that raises everything it touches is not one. The parameters of the
/// two algorithms have no common measure, so a change of algorithm is judged by the weaker
/// one it can move to, never by the numbers: AES-KDF to Argon2 is a raise only when every
/// Argon2 value reaches the KeePassXC defaults, because 10^9 AES rounds is far dearer per
/// guess than Argon2 at 1 MiB, one pass and one lane, which passes the file limits.
#[must_use]
pub(crate) fn kdf_loosens(old: KdfCost, new: KdfCost) -> bool {
    match (old, new) {
        (KdfCost::Argon2 { .. }, KdfCost::AesKdf { .. }) => true,
        (KdfCost::AesKdf { .. }, KdfCost::Argon2 { iterations, memory_kib, parallelism, .. }) => {
            iterations < KEEPASSXC_DEFAULT_PASSES
                || memory_kib < KEEPASSXC_DEFAULT_MEMORY_KIB
                || parallelism < KEEPASSXC_DEFAULT_LANES
        }
        (KdfCost::AesKdf { rounds: before }, KdfCost::AesKdf { rounds: after }) => after < before,
        (
            KdfCost::Argon2 {
                variant: variant_before,
                iterations: iterations_before,
                memory_kib: memory_before,
                parallelism: lanes_before,
            },
            KdfCost::Argon2 {
                variant: variant_after,
                iterations: iterations_after,
                memory_kib: memory_after,
                parallelism: lanes_after,
            },
        ) => {
            // Argon2d resists side channels less than Argon2id: moving to it is a loss even
            // at the same cost.
            let to_the_weaker_variant =
                variant_before == Argon2Variant::Id && variant_after == Argon2Variant::D;
            to_the_weaker_variant
                || iterations_after < iterations_before
                || memory_after < memory_before
                || lanes_after < lanes_before
        }
        // PBKDF2 is no KeePass key derivation; any move to or from it is judged weak.
        _ => true,
    }
}

/// What a request resolved to against the settings the file has: the write, the dialog's
/// lines and what the answer says.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The values to write.
    write: OwnedSettingsWrite,
    /// One line per setting that changes, in the order of the dialog.
    pub(crate) lines: Vec<prompt::PolicyChange>,
    /// The settings that change, as the answer and the audit record name them.
    pub(crate) changed: Vec<&'static str>,
    /// A history limit is lowered: the older versions go when an item is next saved.
    pub(crate) prunes_history: bool,
    /// The folder that becomes the recycle bin, as the dialog named it.
    bin_group: Option<BinFolder>,
}

/// [`SettingsWrite`] with the strings owned.
#[derive(Debug, Default, PartialEq, Eq)]
struct OwnedSettingsWrite {
    name: Option<String>,
    description: Option<String>,
    cipher: Option<&'static str>,
    compression: Option<&'static str>,
    kdf: Option<KdfCost>,
    recycle_bin: Option<bool>,
    recycle_bin_group: Option<String>,
    history_max_items: Option<i64>,
    history_max_size: Option<i64>,
}

impl OwnedSettingsWrite {
    fn as_write(&self) -> SettingsWrite<'_> {
        SettingsWrite {
            name: self.name.as_deref(),
            description: self.description.as_deref(),
            cipher: self.cipher,
            compression: self.compression,
            kdf: self.kdf,
            recycle_bin: self.recycle_bin,
            recycle_bin_group: self.recycle_bin_group.as_deref(),
            history_max_items: self.history_max_items,
            history_max_size: self.history_max_size,
        }
    }
}

fn invalid(what: &str, expected: &str, received: impl std::fmt::Display) -> Refusal {
    Refusal::new("invalid-setting", format!("({what}): expected {expected} | received: {received}"))
}

/// The cipher a request names.
fn cipher_of(name: &str) -> Result<&'static str, Refusal> {
    match name {
        "aes256" => Ok("aes256"),
        "chacha20" => Ok("chacha20"),
        "twofish" => Ok("twofish"),
        other => Err(invalid("cipher", "aes256 | chacha20 | twofish", format!("{other:?}"))),
    }
}

/// The cipher as the dialog says it.
fn cipher_words(name: &str) -> String {
    match name {
        "aes256" => "AES-256".to_owned(),
        "chacha20" => "ChaCha20".to_owned(),
        // Stock KeePass 2 has no Twofish: it opens such a file only with the TwofishCipher plugin.
        "twofish" => "Twofish (KeePass 2 opens it only with a plugin)".to_owned(),
        other => other.to_owned(),
    }
}

/// The compression a request names.
fn compression_of(name: &str) -> Result<&'static str, Refusal> {
    match name {
        "gzip" => Ok("gzip"),
        "none" => Ok("none"),
        other => Err(invalid("compression", "gzip | none", format!("{other:?}"))),
    }
}

/// The name of an Argon2 variant or of AES-KDF as a request writes it.
const fn kdf_name(cost: KdfCost) -> &'static str {
    match cost {
        KdfCost::Argon2 { variant: Argon2Variant::Id, .. } => "argon2id",
        KdfCost::Argon2 { variant: Argon2Variant::D, .. } => "argon2d",
        KdfCost::AesKdf { .. } => "aes-kdf",
        KdfCost::Pbkdf2 { .. } => "pbkdf2",
    }
}

/// The key derivation a request resolves to. Parameters it leaves out stay as the file has
/// them, or come from the KeePassXC defaults for `kdf_defaults` or a change of algorithm.
///
/// # Errors
/// A name that is none of the three, a parameter the algorithm has none of, AES-KDF with no
/// rounds named, or a value out of [`KdfLimits::FILE`].
fn resolved_kdf(
    current: KdfCost,
    asked: &KeepassSettingsChanges,
    in_kdbx_3: bool,
) -> Result<KdfCost, Refusal> {
    let defaults = KdfCost::Argon2 {
        variant: Argon2Variant::Id,
        iterations: KEEPASSXC_DEFAULT_PASSES,
        memory_kib: KEEPASSXC_DEFAULT_MEMORY_KIB,
        parallelism: KEEPASSXC_DEFAULT_LANES,
    };
    let argon2_parameters = asked.kdf_memory_kib.is_some()
        || asked.kdf_iterations.is_some()
        || asked.kdf_parallelism.is_some();
    // Starts from the defaults when asked to, and otherwise from what the file has.
    let base = if asked.kdf_defaults { defaults } else { current };
    let name = asked.kdf.as_deref().unwrap_or_else(|| kdf_name(base));
    let new = match name {
        "argon2id" | "argon2d" => {
            if asked.kdf_rounds.is_some() {
                return Err(invalid(
                    "key derivation rounds",
                    "no rounds for Argon2, which has memory, iterations and parallelism",
                    format!("{} rounds", asked.kdf_rounds.unwrap_or_default()),
                ));
            }
            let variant = if name == "argon2d" { Argon2Variant::D } else { Argon2Variant::Id };
            // A change from AES-KDF has no Argon2 parameters of its own to keep.
            let (iterations, memory_kib, parallelism) = match base {
                KdfCost::Argon2 { iterations, memory_kib, parallelism, .. } => {
                    (iterations, memory_kib, parallelism)
                }
                _ => (
                    KEEPASSXC_DEFAULT_PASSES,
                    KEEPASSXC_DEFAULT_MEMORY_KIB,
                    KEEPASSXC_DEFAULT_LANES,
                ),
            };
            KdfCost::Argon2 {
                variant,
                iterations: asked.kdf_iterations.unwrap_or(iterations),
                memory_kib: asked.kdf_memory_kib.unwrap_or(memory_kib),
                parallelism: asked.kdf_parallelism.map_or(parallelism, u64::from),
            }
        }
        "aes-kdf" => {
            if argon2_parameters {
                return Err(invalid(
                    "key derivation",
                    "no memory, iterations or parallelism for AES-KDF, which has rounds",
                    "an Argon2 parameter with aes-kdf",
                ));
            }
            let rounds = match (asked.kdf_rounds, base) {
                (Some(rounds), _) => rounds,
                (None, KdfCost::AesKdf { rounds }) => rounds,
                (None, _) => {
                    return Err(invalid(
                        "key derivation rounds",
                        "the rounds, to change from Argon2 to AES-KDF",
                        "none",
                    ));
                }
            };
            KdfCost::AesKdf { rounds }
        }
        other => {
            return Err(invalid(
                "key derivation",
                "argon2id | argon2d | aes-kdf",
                format!("{other:?}"),
            ));
        }
    };
    if in_kdbx_3 && matches!(new, KdfCost::Argon2 { .. }) {
        return Err(invalid(
            "key derivation",
            "AES-KDF, which is all a KDBX 3 file holds",
            "Argon2, which needs KDBX 4; save the file as KDBX 4 in KeePassXC or KeePass 2 first",
        ));
    }
    // A database already on weaker settings than the limits (opened with `accept_weak_kdf`)
    // is not refused for naming what it has; only what would be written is checked.
    if new == current {
        return Ok(new);
    }
    new.validate(&KdfLimits::FILE).map_err(|error| {
        Refusal::new("invalid-setting", format!("{error}; the limits are those chaveiro opens"))
    })?;
    Ok(new)
}

/// A history limit as the dialog says it.
fn limit_words(value: i64, bytes: bool) -> String {
    if value < 0 {
        return "no limit".to_owned();
    }
    if bytes && value % BYTES_PER_MIB == 0 {
        return format!("{} MiB", value / BYTES_PER_MIB);
    }
    if bytes { format!("{value} bytes") } else { value.to_string() }
}

/// Whether a limit that is `to` instead of `from` throws away what the old one kept.
const fn lowers_limit(from: i64, to: i64) -> bool {
    // -1 is no limit: the highest there is.
    to >= 0 && (from < 0 || to < from)
}

/// A history limit a request names.
fn checked_limit(what: &str, value: i64, ceiling: i64, unit: &str) -> Result<i64, Refusal> {
    if (-1..=ceiling).contains(&value) {
        return Ok(value);
    }
    Err(invalid(what, &format!("-1 for no limit, or 0 to {ceiling} {unit}"), value))
}

fn on_off(value: bool) -> String {
    if value { "on" } else { "off" }.to_owned()
}

fn shown_text(value: &str) -> String {
    if value.is_empty() { "(none)".to_owned() } else { value.to_owned() }
}

/// Whether `asked` names the folder `bin` is, by its id or its path as `vault folder list`
/// writes one (one slash at either end ignored, any case).
fn names_the_bin(bin: &BinFolder, asked: &str) -> bool {
    let trimmed = asked.strip_prefix('/').unwrap_or(asked);
    let trimmed = trimmed.strip_suffix('/').unwrap_or(trimmed);
    bin.id.eq_ignore_ascii_case(asked) || bin.path.to_lowercase() == trimmed.to_lowercase()
}

/// The folder `asked` makes the recycle bin, or `None` when it names the bin the file has.
///
/// The folders are those of [`VaultService::folders`](super::VaultService::folders), which
/// leave out the root and the bin, so the root can never be found among them; it is refused
/// by its name for what it is. A folder inside the current bin is refused too: the old bin
/// would then hold the new one, and a folder that holds the bin cannot be moved into it, so
/// the old bin could never be deleted. Choosing the bin is not a loosening: it takes the
/// click every other setting takes.
///
/// # Errors
/// `invalid-setting` for the top level, `folder-trashed` for a folder in the current bin,
/// `folder-not-found` for no folder of that name and `ambiguous-folder` for several.
fn chosen_bin_group<'a>(
    current: Option<&BinFolder>,
    asked: &str,
    folders: &'a [FolderListing],
) -> Result<Option<&'a FolderListing>, Refusal> {
    if asked.trim_matches('/').trim().is_empty() {
        return Err(invalid(
            "recycle bin group",
            "a folder below the top level",
            "the top level, which is the root group: everything would be in the bin",
        ));
    }
    if current.is_some_and(|bin| names_the_bin(bin, asked)) {
        return Ok(None);
    }
    match name_matches(folders, asked, false).as_slice() {
        [one] => Ok(Some(*one)),
        [] if name_matches(folders, asked, true).is_empty() => Err(Refusal::new(
            "folder-not-found",
            format!(
                "({OPERATION} --recycle-bin-group {asked:?}): expected a folder of the database \
                 | received: none; `chaveiro vault folder list` shows them"
            ),
        )),
        [] => Err(Refusal::new(
            "folder-trashed",
            format!(
                "({OPERATION} --recycle-bin-group {asked:?}): expected a folder outside the \
                 current recycle bin | received: one inside it, which would leave the old bin \
                 holding the new one; `chaveiro vault folder restore` brings it out first"
            ),
        )),
        several => Err(ambiguous(OPERATION, asked, several)),
    }
}

/// Whether `chosen`, the folder the dialog named, is still that folder among `folders`: at
/// its path, outside the recycle bin.
///
/// # Errors
/// The words of the conflict, for the folder renamed, moved, deleted or put in the bin
/// while the dialog was open.
fn chosen_folder_holds(chosen: &BinFolder, folders: &[FolderListing]) -> Result<(), String> {
    let holds = folders.iter().any(|folder| {
        folder.id == chosen.id && !folder.trashed && folder.path.join("/") == chosen.path
    });
    if holds {
        return Ok(());
    }
    Err(format!(
        "({OPERATION}): expected the folder {:?} the dialog named, outside the recycle bin | \
         received: it was renamed, moved, deleted or put in the bin meanwhile; nothing was \
         written, run it again",
        chosen.path
    ))
}

/// The dialog's words for the recycle bin moving from `from` to `to`: where it goes, and
/// what happens to what the old bin holds.
fn bin_group_words(from: Option<&BinFolder>, to: &FolderListing) -> (String, String) {
    let to_path = to.path.join("/");
    match from {
        Some(old) => (
            old.path.clone(),
            format!("{to_path} (what is in {} stays there, out of the recycle bin)", old.path),
        ),
        None => ("(none)".to_owned(), to_path),
    }
}

/// Resolves what a request asks against the settings the file has: validates each value,
/// leaves out what already holds, and words each change for the dialog.
///
/// `folders` are the folders of the database, which a request for the recycle bin's group
/// is looked up in; they are left unread when it names none.
///
/// # Errors
/// `invalid-setting` for a value out of range or a combination that means nothing, the
/// refusals of [`chosen_bin_group`] for a bin's group that cannot be, and
/// `nothing-to-change` when every setting the request names already holds.
pub(super) fn plan(
    current: &DatabaseSettings,
    asked: &KeepassSettingsChanges,
    folders: &[FolderListing],
) -> Result<Plan, Refusal> {
    let mut write = OwnedSettingsWrite::default();
    let mut lines = Vec::new();
    let mut changed = Vec::new();
    let mut prunes_history = false;
    let mut bin_group = None;
    let mut line = |setting: &'static str, from: String, to: String, loosens: bool| {
        changed.push(setting);
        lines.push(prompt::PolicyChange { setting: setting.to_owned(), from, to, loosens });
    };

    if let Some(name) = asked.name.as_deref().filter(|name| *name != current.name) {
        write.name = Some(name.to_owned());
        line("name", shown_text(&current.name), shown_text(name), false);
    }
    if let Some(description) =
        asked.description.as_deref().filter(|text| *text != current.description)
    {
        write.description = Some(description.to_owned());
        line("description", shown_text(&current.description), shown_text(description), false);
    }
    if let Some(cipher) = asked.cipher.as_deref().map(cipher_of).transpose()?
        && cipher != current.cipher
    {
        write.cipher = Some(cipher);
        line("cipher", cipher_words(&current.cipher), cipher_words(cipher), false);
    }
    if let Some(compression) = asked.compression.as_deref().map(compression_of).transpose()?
        && compression != current.compression
    {
        write.compression = Some(compression);
        line("compression", current.compression.clone(), compression.to_owned(), false);
    }
    let asks_kdf = asked.kdf.is_some()
        || asked.kdf_defaults
        || asked.kdf_memory_kib.is_some()
        || asked.kdf_iterations.is_some()
        || asked.kdf_parallelism.is_some()
        || asked.kdf_rounds.is_some();
    if asks_kdf {
        let in_kdbx_3 = current.format.starts_with("KDBX 3");
        let new = resolved_kdf(current.kdf, asked, in_kdbx_3)?;
        if new != current.kdf {
            write.kdf = Some(new);
            line(
                "key-derivation",
                current.kdf.to_string(),
                new.to_string(),
                kdf_loosens(current.kdf, new),
            );
        }
    }
    if let Some(on) = asked.recycle_bin.filter(|on| *on != current.recycle_bin) {
        write.recycle_bin = Some(on);
        line("recycle-bin", on_off(current.recycle_bin), on_off(on), false);
    }
    if let Some(group) = asked.recycle_bin_group.as_deref()
        && let Some(folder) = chosen_bin_group(current.recycle_bin_group.as_ref(), group, folders)?
    {
        write.recycle_bin_group = Some(folder.id.clone());
        let (from, to) = bin_group_words(current.recycle_bin_group.as_ref(), folder);
        // Not a loosening: it asks for the click every other setting takes.
        line("recycle-bin-group", from, to, false);
        bin_group = Some(BinFolder { id: folder.id.clone(), path: folder.path.join("/") });
    }
    if let Some(items) = asked.history_max_items {
        let items = checked_limit("history items", items, MAX_HISTORY_ITEMS, "versions")?;
        if items != current.history_max_items {
            write.history_max_items = Some(items);
            let lowers = lowers_limit(current.history_max_items, items);
            prunes_history |= lowers;
            let words = limit_words(items, false);
            let to = if lowers {
                format!("{words} (older versions go when an item is next saved)")
            } else {
                words
            };
            line("history-max-items", limit_words(current.history_max_items, false), to, false);
        }
    }
    if let Some(size) = asked.history_max_size {
        let size = checked_limit("history size", size, MAX_HISTORY_BYTES, "bytes")?;
        if size != current.history_max_size {
            write.history_max_size = Some(size);
            let lowers = lowers_limit(current.history_max_size, size);
            prunes_history |= lowers;
            let words = limit_words(size, true);
            let to = if lowers {
                format!("{words} (older versions go when an item is next saved)")
            } else {
                words
            };
            line("history-max-size", limit_words(current.history_max_size, true), to, false);
        }
    }
    if changed.is_empty() {
        return Err(Refusal::new(
            "nothing-to-change",
            format!(
                "({OPERATION}): expected a setting that differs from the database's | received: \
                 {}",
                if *asked == KeepassSettingsChanges::default() {
                    "no setting named"
                } else {
                    "every setting named already holds"
                }
            ),
        ));
    }
    Ok(Plan { write, lines, changed, prunes_history, bin_group })
}

/// The settings as the protocol carries them.
fn settings_answer(vault: &OpenVault, settings: &DatabaseSettings) -> KeepassSettings {
    let (kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_rounds) = match settings.kdf {
        KdfCost::Argon2 { iterations, memory_kib, parallelism, .. } => {
            (Some(memory_kib), Some(iterations), u32::try_from(parallelism).ok(), None)
        }
        KdfCost::AesKdf { rounds } => (None, None, None, Some(rounds)),
        KdfCost::Pbkdf2 { .. } => (None, None, None, None),
    };
    KeepassSettings {
        path: vault.source.clone(),
        format: settings.format.clone(),
        name: settings.name.clone(),
        description: settings.description.clone(),
        cipher: settings.cipher.clone(),
        compression: settings.compression.clone(),
        key_derivation: settings.kdf.to_string(),
        kdf: kdf_name(settings.kdf).to_owned(),
        kdf_memory_kib,
        kdf_iterations,
        kdf_parallelism,
        kdf_rounds,
        recycle_bin: settings.recycle_bin,
        recycle_bin_group: settings.recycle_bin_group.as_ref().map(|bin| bin.path.clone()),
        history_max_items: settings.history_max_items,
        history_max_size: settings.history_max_size,
    }
}

/// Refuses a vault that is not a KeePass database: an account on a server has no such
/// settings of its own to change from here.
fn check_keepass(vault: &OpenVault) -> Result<(), Refusal> {
    if vault.kind == VaultKind::Keepass {
        return Ok(());
    }
    Err(Refusal::new(
        "not-a-keepass-database",
        format!(
            "({OPERATION}): expected a KeePass database, whose key derivation, cipher and \
             limits are set here | received: vault {:?}, a Bitwarden account; its settings are \
             changed in the web vault",
            vault.source
        ),
    ))
}

/// The settings the unlocked vault has.
fn current_settings(vault: &OpenVault) -> Result<DatabaseSettings, Refusal> {
    vault.service.database_settings().map_err(|error| match error {
        WriteError::Refused(reason) | WriteError::Unavailable(reason) => {
            Refusal::new("unavailable", format!("({OPERATION}): {reason}"))
        }
        other => Refusal::new("unavailable", format!("({OPERATION}): {other}")),
    })
}

/// Answers `vault-keepass-settings`. A locked vault is unlocked first when `prompt` allows
/// a dialog, as for a list of items.
pub(crate) fn show(
    state: &DaemonState,
    caller: &crate::control::Caller<'_>,
    prompt: bool,
) -> Result<KeepassSettings, ControlError> {
    let vault = open_vault(state, caller)?;
    check_keepass(vault).map_err(Refusal::into_error)?;
    match vault.service.state() {
        VaultState::LoggedOut { .. } => return Err(logged_out(vault, "show the settings")),
        VaultState::Locked { .. } if !prompt => {
            return Err(ControlError::new(
                ErrorCode::VaultLocked,
                format!(
                    "(vault {}): expected an unlocked vault to show the settings without \
                     asking | received: locked",
                    vault.source
                ),
            )
            .with_reason("vault-locked"));
        }
        VaultState::Locked { .. } => {
            unlock(state, caller)?;
        }
        VaultState::Unlocked { .. } => {}
    }
    let settings = current_settings(vault).map_err(Refusal::into_error)?;
    Ok(settings_answer(vault, &settings))
}

/// Answers `vault-keepass-settings-set`.
pub(crate) fn set(
    state: &DaemonState,
    caller: &crate::control::Caller<'_>,
    asked: &KeepassSettingsChanges,
) -> Result<KeepassSettingsChanged, ControlError> {
    let vault = open_vault(state, caller)?;
    let mut target = Target {
        name: vault.source.clone(),
        id: None,
        purpose: "change database settings".to_owned(),
    };
    let refuse = |target: &Target, refusal: Refusal| {
        state.audit.record(AuditEvent {
            reason: Some(refusal.reason.to_owned()),
            ..write_event(caller, AuditOutcome::Refused, target)
        });
        refusal.error.with_reason(refusal.reason)
    };
    check_keepass(vault).map_err(|refusal| refuse(&target, refusal))?;
    check_unlocked(vault).map_err(|refusal| refuse(&target, refusal))?;
    let shown = current_settings(vault).map_err(|refusal| refuse(&target, refusal))?;
    // The folders are read only for a request that names the bin's group.
    let folders = if asked.recycle_bin_group.is_some() {
        vault.service.folders().map_err(|error| {
            refuse(&target, Refusal::new("unavailable", format!("({OPERATION}): {error}")))
        })?
    } else {
        Vec::new()
    };
    let plan = plan(&shown, asked, &folders).map_err(|refusal| refuse(&target, refusal))?;
    // The audit record names the settings, never a value.
    target.purpose = format!("change database settings: {}", plan.changed.join(", "));

    let action = prompt::Action::ChangeDatabaseSettings { changes: plan.lines.clone() };
    let approval = approve_about(
        state,
        vault,
        caller,
        OPERATION,
        action,
        crate::vault::database_subject(&vault.source),
        &target,
    )?;

    // What is written is what the dialog showed: another client's write or a reload of the
    // file while the user read it must not slip under the approval.
    let unchanged = || {
        let now =
            vault.service.database_settings().map_err(|error| format!("({OPERATION}): {error}"))?;
        if now != shown {
            return Err(format!(
                "({OPERATION}): expected the settings as the dialog showed them | received: they \
                 changed meanwhile; nothing was written, run it again to see them"
            ));
        }
        // The folder is no setting, so it is checked on its own: the user approved the bin
        // being the folder of that path, not whatever the id names after a rename or a move.
        if let Some(chosen) = &plan.bin_group {
            let folders =
                vault.service.folders().map_err(|error| format!("({OPERATION}): {error}"))?;
            return chosen_folder_holds(chosen, &folders);
        }
        Ok(())
    };
    let written = match vault
        .service
        .write_if_unchanged(&PlannedWrite::Settings(plan.write.as_write()), &unchanged)
    {
        Ok(written) => written,
        Err(CheckedWriteError::Changed(problem)) => {
            state.audit.record(AuditEvent {
                reason: Some("conflict".to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Refused, &target)
            });
            return Err(ControlError::new(ErrorCode::Failed, problem).with_reason("conflict"));
        }
        Err(CheckedWriteError::Write(error)) => {
            let keyring_problem = vault.service.keyring_problem();
            let (reason, failure) = write_failure(
                OPERATION,
                &vault.source,
                vault.kind,
                keyring_problem.as_deref(),
                &error,
            );
            state.audit.record(AuditEvent {
                reason: Some(reason.to_owned()),
                approval: Some(approval.to_owned()),
                ..write_event(caller, AuditOutcome::Failed, &target)
            });
            return Err(failure.with_reason(reason));
        }
    };
    state.audit.record(AuditEvent {
        approval: Some(approval.to_owned()),
        ..write_event(caller, AuditOutcome::Allowed, &target)
    });
    // The file the write left is what the vault holds now.
    let now = current_settings(vault).map_err(Refusal::into_error)?;
    Ok(KeepassSettingsChanged {
        changed: plan.changed.iter().map(|name| (*name).to_owned()).collect(),
        settings: settings_answer(vault, &now),
        prunes_history: plan.prunes_history,
        sync_problem: written.sync_problem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARGON2ID: KdfCost = KdfCost::Argon2 {
        variant: Argon2Variant::Id,
        iterations: KEEPASSXC_DEFAULT_PASSES,
        memory_kib: 64 * 1024,
        parallelism: KEEPASSXC_DEFAULT_LANES,
    };

    const fn argon2(
        variant: Argon2Variant,
        iterations: u64,
        memory_mib: u64,
        lanes: u64,
    ) -> KdfCost {
        KdfCost::Argon2 { variant, iterations, memory_kib: memory_mib * 1024, parallelism: lanes }
    }

    #[test]
    fn twofish_is_worded_with_the_plugin_it_needs_in_keepass_2() {
        assert_eq!(cipher_words("aes256"), "AES-256");
        assert!(
            cipher_words("twofish").contains("KeePass 2 opens it only with a plugin"),
            "(twofish): expected the plugin named | received: {}",
            cipher_words("twofish")
        );
    }

    #[test]
    fn lowering_any_one_argon2_parameter_loosens_and_raising_it_does_not() {
        let id = Argon2Variant::Id;
        for (label, new, loosens) in [
            ("memory lowered", argon2(id, 10, 32, 2), true),
            ("memory raised", argon2(id, 10, 128, 2), false),
            ("passes lowered", argon2(id, 9, 64, 2), true),
            ("passes raised", argon2(id, 11, 64, 2), false),
            ("lanes lowered", argon2(id, 10, 64, 1), true),
            ("lanes raised", argon2(id, 10, 64, 4), false),
            ("nothing changed", ARGON2ID, false),
            // One parameter raised does not pay for another lowered.
            ("memory raised, passes lowered", argon2(id, 5, 256, 2), true),
            ("all raised", argon2(id, 20, 128, 4), false),
        ] {
            assert_eq!(kdf_loosens(ARGON2ID, new), loosens, "({label}): {new}");
        }
    }

    #[test]
    fn argon2d_for_argon2id_loosens_even_at_the_same_cost_and_the_other_way_does_not() {
        let same_cost_d = argon2(Argon2Variant::D, 10, 64, 2);
        assert!(kdf_loosens(ARGON2ID, same_cost_d), "(Argon2id to Argon2d, same cost)");
        assert!(!kdf_loosens(same_cost_d, ARGON2ID), "(Argon2d to Argon2id, same cost)");
        // The variant alone does not hide a lowered parameter.
        assert!(kdf_loosens(same_cost_d, argon2(Argon2Variant::Id, 10, 32, 2)));
    }

    #[test]
    fn aes_kdf_is_a_loosening_from_argon2_and_fewer_aes_rounds_loosen() {
        let aes = |rounds| KdfCost::AesKdf { rounds };
        assert!(kdf_loosens(ARGON2ID, aes(1_000_000_000)), "(Argon2 to AES-KDF)");
        // The numbers of the two do not compare: a move to Argon2 is a raise only at the
        // KeePassXC defaults or above in every parameter, whatever the rounds it leaves.
        let id = Argon2Variant::Id;
        for (label, new, loosens) in [
            ("the defaults", ARGON2ID, false),
            ("above the defaults", argon2(id, 20, 128, 4), false),
            ("one pass, 1 MiB and one lane", argon2(id, 1, 1, 1), true),
            ("one pass short", argon2(id, 9, 64, 2), true),
            ("memory short", argon2(id, 10, 63, 2), true),
            ("one lane", argon2(id, 10, 64, 1), true),
        ] {
            assert_eq!(
                kdf_loosens(aes(1_000_000_000), new),
                loosens,
                "(AES-KDF to {label}): {new}"
            );
        }
        assert!(kdf_loosens(aes(100_000), aes(99_999)), "(fewer rounds)");
        assert!(!kdf_loosens(aes(100_000), aes(100_001)), "(more rounds)");
        assert!(!kdf_loosens(aes(100_000), aes(100_000)), "(same rounds)");
    }

    fn current() -> DatabaseSettings {
        DatabaseSettings {
            format: "KDBX 4.0".into(),
            name: "Home".into(),
            description: String::new(),
            cipher: "aes256".into(),
            compression: "gzip".into(),
            kdf: ARGON2ID,
            recycle_bin: true,
            recycle_bin_group: Some(BinFolder { id: "b1".into(), path: "Recycle Bin".into() }),
            history_max_items: 10,
            history_max_size: 6 * 1024 * 1024,
        }
    }

    fn planned(asked: KeepassSettingsChanges) -> Plan {
        plan(&current(), &asked, &[]).unwrap_or_else(|refusal| panic!("{}", refusal.error.message))
    }

    fn folder(id: &str, path: &[&str], trashed: bool) -> FolderListing {
        FolderListing {
            id: id.to_owned(),
            parent: None,
            name: (*path.last().unwrap()).to_owned(),
            path: path.iter().map(|part| (*part).to_owned()).collect(),
            items: 0,
            trashed,
        }
    }

    fn folders() -> Vec<FolderListing> {
        vec![
            folder("f1", &["Work"], false),
            folder("f2", &["Work", "Servers"], false),
            folder("f3", &["Home", "Servers"], false),
            folder("f4", &["Old"], true),
        ]
    }

    fn asks_bin_group(group: &str) -> KeepassSettingsChanges {
        KeepassSettingsChanges { recycle_bin_group: Some(group.into()), ..Default::default() }
    }

    fn bin_group_refusal(group: &str) -> Refusal {
        match plan(&current(), &asks_bin_group(group), &folders()) {
            Ok(plan) => {
                panic!("(bin group {group:?}): expected a refusal | received: {:?}", plan.changed)
            }
            Err(refusal) => refusal,
        }
    }

    #[test]
    fn a_folder_path_becomes_the_bin_group_as_a_click_with_the_old_bins_contents_said_to_stay() {
        let plan = plan(&current(), &asks_bin_group("work/SERVERS"), &folders()).unwrap();

        assert_eq!(plan.write.recycle_bin_group.as_deref(), Some("f2"));
        assert_eq!(plan.changed, ["recycle-bin-group"]);
        let line = &plan.lines[0];
        assert!(!line.loosens, "(recycle bin group): expected a click, not a loosening");
        assert_eq!(line.from, "Recycle Bin");
        assert_eq!(
            line.to,
            "Work/Servers (what is in Recycle Bin stays there, out of the recycle bin)"
        );
    }

    #[test]
    fn a_folder_id_names_the_bin_group_too_and_a_file_without_a_bin_has_no_old_bin_to_say() {
        let none = DatabaseSettings { recycle_bin_group: None, ..current() };

        let plan = plan(&none, &asks_bin_group("f1"), &folders()).unwrap();

        assert_eq!(plan.write.recycle_bin_group.as_deref(), Some("f1"));
        assert_eq!((plan.lines[0].from.as_str(), plan.lines[0].to.as_str()), ("(none)", "Work"));
    }

    #[test]
    fn the_folder_that_is_the_bin_already_is_nothing_to_change_by_path_or_id() {
        for asked in ["Recycle Bin", "/recycle bin/", "b1"] {
            let refusal = bin_group_refusal(asked);
            assert_eq!(refusal.reason, "nothing-to-change", "({asked:?})");
        }
    }

    #[test]
    fn the_top_level_is_refused_as_the_root_group_the_bin_cannot_be() {
        for asked in ["", "/", "  "] {
            let refusal = bin_group_refusal(asked);
            assert_eq!(refusal.reason, "invalid-setting", "({asked:?})");
            assert!(
                refusal.error.message.contains("the top level, which is the root group"),
                "(root as the bin group): expected the root named | received: {}",
                refusal.error.message
            );
        }
    }

    #[test]
    fn a_folder_inside_the_current_bin_is_refused_with_how_to_bring_it_out() {
        let refusal = bin_group_refusal("Old");

        assert_eq!(refusal.reason, "folder-trashed");
        assert!(
            refusal.error.message.contains("old bin holding the new one")
                && refusal.error.message.contains("vault folder restore"),
            "(folder in the bin): expected the cycle and the way out | received: {}",
            refusal.error.message
        );
    }

    #[test]
    fn a_missing_or_ambiguous_folder_is_refused_before_any_dialog() {
        let missing = bin_group_refusal("Nowhere");
        assert_eq!(missing.reason, "folder-not-found");
        assert!(missing.error.message.contains("vault folder list"), "{}", missing.error.message);

        // A name without its parent is no path of any folder.
        assert_eq!(bin_group_refusal("Servers").reason, "folder-not-found");

        // Two folders of one name in one folder have the same path; their ids tell them apart.
        let twins = [folder("f5", &["Dup"], false), folder("f6", &["Dup"], false)];
        let several = match plan(&current(), &asks_bin_group("Dup"), &twins) {
            Ok(plan) => panic!("(Dup): expected a refusal | received: {:?}", plan.changed),
            Err(refusal) => refusal,
        };
        assert_eq!(several.reason, "ambiguous-folder");
        assert!(
            several.error.message.contains("f5") && several.error.message.contains("f6"),
            "(ambiguous): expected both ids | received: {}",
            several.error.message
        );
        let by_id = plan(&current(), &asks_bin_group("f6"), &twins).unwrap();
        assert_eq!(by_id.write.recycle_bin_group.as_deref(), Some("f6"));
    }

    #[test]
    fn a_bin_group_between_other_settings_takes_its_place_in_the_dialog_order() {
        let asked = KeepassSettingsChanges {
            recycle_bin: Some(false),
            recycle_bin_group: Some("Work".into()),
            history_max_items: Some(2),
            ..Default::default()
        };

        let plan = plan(&current(), &asked, &folders()).unwrap();

        assert_eq!(plan.changed, ["recycle-bin", "recycle-bin-group", "history-max-items"]);
    }

    #[test]
    fn the_folder_the_dialog_named_must_hold_when_the_write_lands() {
        let chosen = BinFolder { id: "f2".into(), path: "Work/Servers".into() };
        assert_eq!(chosen_folder_holds(&chosen, &folders()), Ok(()));

        let renamed = [folder("f2", &["Work", "Machines"], false)];
        let moved_to_the_bin = [folder("f2", &["Old", "Servers"], true)];
        for (label, now) in [
            ("renamed", &renamed[..]),
            ("put in the bin", &moved_to_the_bin[..]),
            ("deleted", &[][..]),
        ] {
            let problem = chosen_folder_holds(&chosen, now).unwrap_err();
            assert!(
                problem.contains("renamed, moved, deleted or put in the bin meanwhile")
                    && problem.contains("Work/Servers"),
                "({label}): expected the conflict naming the folder | received: {problem}"
            );
        }
    }

    #[test]
    fn the_defaults_reset_the_key_derivation_and_a_raise_is_not_marked() {
        let weaker = DatabaseSettings { kdf: argon2(Argon2Variant::Id, 2, 8, 1), ..current() };
        let plan = plan(
            &weaker,
            &KeepassSettingsChanges { kdf_defaults: true, ..Default::default() },
            &[],
        )
        .unwrap();
        assert_eq!(plan.write.kdf, Some(ARGON2ID));
        assert_eq!(plan.changed, ["key-derivation"]);
        assert!(!plan.lines[0].loosens, "(defaults over a weaker file): expected a raise");
        // Defaults with one value overridden.
        let plan = planned(KeepassSettingsChanges {
            kdf_defaults: true,
            kdf_iterations: Some(5),
            ..Default::default()
        });
        assert_eq!(plan.write.kdf, Some(argon2(Argon2Variant::Id, 5, 64, 2)));
        assert!(
            plan.lines[0].loosens,
            "(defaults with fewer passes than the file): expected a loosening"
        );
    }

    #[test]
    fn a_partial_key_derivation_change_keeps_the_parameters_it_does_not_name() {
        let plan = planned(KeepassSettingsChanges {
            kdf_memory_kib: Some(128 * 1024),
            ..Default::default()
        });
        assert_eq!(plan.write.kdf, Some(argon2(Argon2Variant::Id, 10, 128, 2)));
        assert_eq!(
            (plan.lines[0].from.as_str(), plan.lines[0].to.as_str()),
            (
                "Argon2id with 10 iterations, 64 MiB and parallelism 2",
                "Argon2id with 10 iterations, 128 MiB and parallelism 2"
            )
        );
    }

    #[test]
    fn lowering_a_history_limit_says_so_in_the_dialog_and_raising_one_does_not() {
        let lowered =
            planned(KeepassSettingsChanges { history_max_items: Some(2), ..Default::default() });
        assert!(lowered.prunes_history);
        assert_eq!(
            lowered.lines[0].to, "2 (older versions go when an item is next saved)",
            "(lowered limit)"
        );
        let from_unlimited = plan(
            &DatabaseSettings { history_max_size: -1, ..current() },
            &KeepassSettingsChanges { history_max_size: Some(1024 * 1024), ..Default::default() },
            &[],
        )
        .unwrap();
        assert!(from_unlimited.prunes_history, "(a limit where there was none)");
        assert_eq!(from_unlimited.lines[0].from, "no limit");
        let raised = planned(KeepassSettingsChanges {
            history_max_items: Some(-1),
            history_max_size: Some(12 * 1024 * 1024),
            ..Default::default()
        });
        assert!(!raised.prunes_history);
        assert_eq!(
            raised.lines.iter().map(|line| line.to.as_str()).collect::<Vec<_>>(),
            ["no limit", "12 MiB"]
        );
    }

    #[test]
    fn limits_read_in_words_and_a_size_that_is_not_whole_mebibytes_is_in_bytes() {
        assert_eq!(limit_words(-1, true), "no limit");
        assert_eq!(limit_words(0, false), "0");
        assert_eq!(limit_words(6 * 1024 * 1024, true), "6 MiB");
        assert_eq!(limit_words(1500, true), "1500 bytes");
    }

    #[test]
    fn a_database_on_weaker_settings_than_the_limits_may_name_what_it_has() {
        let weak = DatabaseSettings { kdf: KdfCost::AesKdf { rounds: 2 }, ..current() };

        let plan = plan(
            &weak,
            &KeepassSettingsChanges {
                kdf_rounds: Some(2),
                name: Some("Other".into()),
                ..Default::default()
            },
            &[],
        )
        .unwrap();

        assert_eq!(
            plan.changed,
            ["name"],
            "(the same weak rounds): expected no key derivation line"
        );
    }

    #[test]
    fn the_dialog_lists_the_settings_in_one_order_and_names_an_empty_text() {
        let plan = planned(KeepassSettingsChanges {
            history_max_size: Some(1024 * 1024),
            recycle_bin: Some(false),
            description: Some("Kept".into()),
            name: Some(String::new()),
            ..Default::default()
        });
        assert_eq!(plan.changed, ["name", "description", "recycle-bin", "history-max-size"]);
        assert_eq!((plan.lines[0].from.as_str(), plan.lines[0].to.as_str()), ("Home", "(none)"));
        assert_eq!((plan.lines[2].from.as_str(), plan.lines[2].to.as_str()), ("on", "off"));
    }
}
