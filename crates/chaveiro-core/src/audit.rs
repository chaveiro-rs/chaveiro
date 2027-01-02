// SPDX-License-Identifier: GPL-3.0-or-later

//! The audit trail: one record for every signature, secret release and refusal.

use std::fmt;

use serde::{Deserialize, Serialize};

/// What was attempted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditAction {
    /// A signature with an SSH key.
    Sign,
    /// The release of a secret field of a vault item.
    Reveal,
    /// An explicit unlock of a key or of the vault.
    Unlock,
    /// A lock, by the user, a timeout or a session event.
    Lock,
    /// A login to the vault's account on this device.
    Login,
    /// A logout: the account's cache and session leave this device.
    Logout,
    /// A request to add or remove keys or to lock the agent through the ssh-agent
    /// protocol. These are always refused.
    Mutate,
    /// An edit of a key's policy, written into the configuration file.
    Policy,
    /// A write to the vault: a login item created, edited or moved to the trash. The
    /// purpose says which: `create`, `edit <fields>`, `trash`.
    Write,
    /// A sync of the vault with its server. Recorded only when one is refused: the
    /// vault's source is not approved, with the reason `unapproved-source`.
    Sync,
    /// A program the agent starts, the dialog or the window, that the agent would not
    /// start or would not trust: it changed since the agent started, or another program was
    /// attached to it. The subject is the program's file name; the reason, `helper-changed`
    /// or `helper-traced`, and the purpose says what differs or who is attached.
    Helper,
    /// An action a newer agent wrote and this reader does not know. It is read so that
    /// the rest of the log stays readable; written back, it says `unknown`.
    #[serde(other)]
    Unknown,
}

impl AuditAction {
    /// The action as the log writes it, and as `chaveiro log` and the window name it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Reveal => "reveal",
            Self::Unlock => "unlock",
            Self::Lock => "lock",
            Self::Login => "login",
            Self::Logout => "logout",
            Self::Mutate => "mutate",
            Self::Policy => "policy",
            Self::Write => "write",
            Self::Sync => "sync",
            Self::Helper => "helper",
            Self::Unknown => "unknown",
        }
    }
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditOutcome {
    /// Done.
    Allowed,
    /// The user said no, or did not answer in time.
    Denied,
    /// Policy or protocol rules refused it before, or instead of, asking the user.
    Refused,
    /// It was approved but failed.
    Failed,
    /// An outcome a newer agent wrote and this reader does not know.
    #[serde(other)]
    Unknown,
}

impl AuditOutcome {
    /// The outcome as the log writes it, and as `chaveiro log` and the window name it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Refused => "refused",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

/// The process behind a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditProcess {
    /// Process id.
    pub pid: u32,
    /// Executable name.
    pub name: String,
    /// Full path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Names of the parent, grandparent and so on, nearest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
}

/// The SSH user certificate a signature was made with, as the request named it.
///
/// The agent does not verify the certificate: these are the fields the client sent, and the
/// text of `key_id` is whatever the certificate authority wrote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCertificate {
    /// The key id the authority gave the certificate.
    pub key_id: String,
    /// The serial number.
    pub serial: u64,
    /// `SHA256:...` fingerprint of the authority's public key.
    pub authority: String,
    /// Whether this is the certificate the agent serves for the key. False for one the
    /// client brought itself, such as a `CertificateFile` of `ssh`: the agent signed with
    /// the key, and the certificate is only what the client says it is for.
    #[serde(default = "configured_by_default")]
    pub configured: bool,
}

/// A record without the field is from a time when only a served certificate could be named.
const fn configured_by_default() -> bool {
    true
}

/// Every reason the agent writes in [`AuditEvent::reason`], sorted. People and scripts read
/// the log, so a code never changes its name. A new one goes here, in the tables of
/// `docs/command-line.md` and in the window's words; tests compare the three.
pub const AUDIT_REASONS: &[&str] = &[
    "agent-is-read-only",
    "agent-stopped",
    "ambiguous-attachment",
    "ambiguous-collection",
    "ambiguous-field",
    "ambiguous-folder",
    "ambiguous-item",
    "ambiguous-login",
    "ambiguous-organization",
    "api-key-refused",
    "bad-proof",
    "baseline-mac",
    "baseline-not-verified",
    "baseline-unreadable",
    "beyond-item",
    "browser-name-taken",
    "browser-not-paired",
    "browser-pairings-changed",
    "browser-pairings-unusable",
    "browser-pairings-unwritten",
    "browser-unavailable",
    "cancelled",
    "certificate-expired",
    "certificate-not-yet-valid",
    "changed-while-asked",
    "config-changed",
    "config-not-approved",
    "config-unreadable",
    "config-unwritable",
    "conflict",
    "corrupt-key",
    "device-failed",
    "device-missing",
    "device-refused",
    "device-timeout",
    "duplicate-key",
    "enclave-failed",
    "enclave-key-refused",
    "enclave-refused",
    "entry-exists",
    "expired",
    "field-absent",
    "folder-not-found",
    "folder-not-trashed",
    "folder-trashed",
    "gate-tightened",
    "gui-only",
    "helper-changed",
    "helper-traced",
    "helper-unchecked",
    "host-key-mismatch",
    "idle",
    "internal",
    "invalid-collection",
    "invalid-folder",
    "invalid-folder-name",
    "invalid-item",
    "invalid-key",
    "invalid-name",
    "invalid-organization",
    "invalid-pick",
    "invalid-policy",
    "invalid-public-key",
    "invalid-setting",
    "invalidated",
    "io",
    "item-missing",
    "key-changed",
    "key-gone",
    "key-mismatch",
    "key-unavailable",
    "key-unusable",
    "keyring-unavailable",
    "locked",
    "locked-meanwhile",
    "logged-out",
    "login-required",
    "logout",
    "move-in-progress",
    "name-taken",
    "named-by-entry",
    "no-challenge",
    "no-enclave",
    "no-entry",
    "no-history",
    "no-login",
    "no-master-password",
    "no-prompter",
    "no-tpm",
    "no-vault",
    "not-a-keepass-database",
    "not-a-login",
    "not-a-server-account",
    "not-a-web-page",
    "not-asked",
    "not-carried",
    "not-mergeable",
    "not-ssh-data",
    "not-storable",
    "nothing-to-change",
    "nothing-to-empty",
    "on-device",
    "origin-not-allowed",
    "outcome-unknown",
    "password-hidden",
    "prompter-failed",
    "prompter-protocol",
    "read-back-mismatch",
    "read-only-collection",
    "read-only-vault",
    "recently-denied",
    "refused",
    "relative-path",
    "reload-failed",
    "retains-nothing",
    "same-vault",
    "screen-lock",
    "sealing-source-changed",
    "second-factor-unsupported",
    "secret-required",
    "session-mismatch",
    "sha1-refused",
    "sign-failed",
    "source-changed",
    "source-gone",
    "source-not-removed",
    "sources-unapproved",
    "ssh-private-key",
    "sso-not-completed",
    "sso-refused",
    "superseded",
    "suspend",
    "target-unanswered",
    "terminal-needs-secret",
    "timeout",
    "too-many-attempts",
    "too-many-browsers",
    "tpm-failed",
    "tpm-key-changed",
    "tpm-key-exists",
    "tpm-key-missing",
    "tpm-key-refused",
    "unapproved-source",
    "unavailable",
    "unknown-attachment",
    "unknown-field",
    "unknown-item",
    "unknown-key",
    "unknown-version",
    "unprotected",
    "unreadable-item",
    "unsupported-algorithm",
    "unsupported-key-type",
    "unsupported-source",
    "user",
    "user-denied",
    "vault-key",
    "vault-locked",
    "wrong-passphrase",
    "wrong-secret",
    "wrong-type",
];

/// One audit record. The sink that writes it adds the timestamp.
///
/// Records hold names, fingerprints and hosts in clear text, and never a secret: they are
/// meant to be read with `chaveiro log` and in the GUI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    /// What was attempted.
    pub action: AuditAction,
    /// How it ended.
    pub outcome: AuditOutcome,
    /// Why, for anything but a plain success: `origin-not-allowed`, `user-denied`,
    /// `timeout`, `sha1-refused` and so on. Stable identifiers, not prose: one of
    /// [`AUDIT_REASONS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Name of the key or item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// `SHA256:...` fingerprint of the key, or the id of the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    /// What the secret was used for: `login root`, `signature git`, `unrecognized`, or
    /// the name of a revealed field. For a policy edit, what it changes:
    /// `gate confirm → none; retain 8h → session`. For a vault write, `create`, `trash`,
    /// or `edit` and the fields it touches by name: `edit username, password`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// For a reveal to a program the client starts with the value: that program's file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// The host being logged in to, by name or fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Where the request came from: `local`, `wsl`, `wsl:<distribution>`, `container`,
    /// `container:<container or namespace>`, `unknown`, `forwarded:<host>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// How the user approved: `none`, `confirm`, `passphrase`, `master-password`, `burst`,
    /// `quick-unlock` (an unlock the system prompt of Windows Hello or Touch ID approved).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<String>,
    /// The requesting process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<AuditProcess>,
    /// The certificate the request named, when the key was used through one: its key id,
    /// serial and the authority that signed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<AuditCertificate>,
    /// The vault the record is about, by the name of its `[vaults.<name>]` table. None for
    /// a record about no vault, and for the vault of a `[vault]` table, whose records read
    /// as they did before a file could name several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// What lies behind `reason` when the identifier alone cannot say: the message of a
    /// device that failed to sign, such as `(security key): expected a touch within 30 s |
    /// received: none`. Prose for a person, never a secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl AuditEvent {
    /// A record with only the action and outcome set.
    #[must_use]
    pub const fn new(action: AuditAction, outcome: AuditOutcome) -> Self {
        Self {
            action,
            outcome,
            reason: None,
            subject: None,
            subject_id: None,
            purpose: None,
            program: None,
            host: None,
            origin: None,
            approval: None,
            process: None,
            certificate: None,
            vault: None,
            detail: None,
        }
    }

    /// The reason, when it is none of [`AUDIT_REASONS`]: a code somebody forgot to list, or
    /// one that a newer agent wrote.
    #[must_use]
    pub fn unlisted_reason(&self) -> Option<&str> {
        self.reason.as_deref().filter(|reason| !AUDIT_REASONS.contains(reason))
    }
}

/// What a write to the vault or to a database did, as the [`AuditEvent::purpose`] of its
/// record says it. The words are part of the stored log: `Display` writes them and
/// [`WritePurpose::parse`] reads them back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePurpose<'a> {
    /// A new login.
    Create,
    /// A new secure note.
    CreateNote,
    /// A new card.
    CreateCard,
    /// A new identity.
    CreateIdentity,
    /// A new SSH key item, with its fingerprint once it has one.
    CreateSshKey(Option<&'a str>),
    /// An edit, with the names of the fields it touches: `username, password`.
    Edit(&'a str),
    /// An item moved to the trash.
    Trash,
    /// An item deleted for good, in a vault with no trash.
    Delete,
    /// An item brought back from the trash.
    Restore,
    /// Everything in the recycle bin deleted for good.
    EmptyTrash,
    /// A new KeePass database.
    CreateDatabase,
    /// A new master key for a KeePass database.
    ChangeMasterKey,
    /// Changed settings of a KeePass database, with their names once they are known.
    ChangeDatabaseSettings(Option<&'a str>),
    /// A folder is made.
    CreateFolder,
    /// A folder renamed.
    RenameFolder,
    /// A folder moved.
    MoveFolder,
    /// A folder deleted for good.
    DeleteFolder,
    /// A folder moved to the recycle bin.
    TrashFolder,
    /// A folder brought back from the recycle bin.
    RestoreFolder,
    /// An earlier version of an item brought back.
    RestoreHistory,
    /// One earlier version of an item deleted.
    DeleteHistoryVersion,
    /// Every earlier version of an item deleted.
    DeleteHistory,
    /// An item moved to another vault, with where to and what came of it: `"home": started`.
    Move(&'a str),
    /// The items of a file created in the vault; the record names the file.
    Import,
    /// The items of the vault written to a file; the record names the file.
    Export,
}

impl<'a> WritePurpose<'a> {
    /// Reads the purpose of a write. `None` for words this version does not write.
    #[must_use]
    pub fn parse(purpose: &'a str) -> Option<Self> {
        Some(match purpose {
            "create" => Self::Create,
            "create note" => Self::CreateNote,
            "create card" => Self::CreateCard,
            "create identity" => Self::CreateIdentity,
            "create ssh-key" => Self::CreateSshKey(None),
            "trash" => Self::Trash,
            "delete" => Self::Delete,
            "restore" => Self::Restore,
            "empty trash" => Self::EmptyTrash,
            "create database" => Self::CreateDatabase,
            "change master key" => Self::ChangeMasterKey,
            "change database settings" => Self::ChangeDatabaseSettings(None),
            "create folder" => Self::CreateFolder,
            "rename folder" => Self::RenameFolder,
            "move folder" => Self::MoveFolder,
            "delete folder" => Self::DeleteFolder,
            "trash folder" => Self::TrashFolder,
            "restore folder" => Self::RestoreFolder,
            "restore history" => Self::RestoreHistory,
            "delete history version" => Self::DeleteHistoryVersion,
            "delete history" => Self::DeleteHistory,
            "import" => Self::Import,
            "export" => Self::Export,
            _ => {
                if let Some(fingerprint) = purpose.strip_prefix("create ssh-key ") {
                    Self::CreateSshKey(Some(fingerprint))
                } else if let Some(names) = purpose.strip_prefix("change database settings: ") {
                    Self::ChangeDatabaseSettings(Some(names))
                } else if let Some(to) = purpose.strip_prefix("move to ") {
                    Self::Move(to)
                } else {
                    Self::Edit(purpose.strip_prefix("edit ")?)
                }
            }
        })
    }
}

impl fmt::Display for WritePurpose<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let words = match *self {
            Self::Create => "create",
            Self::CreateNote => "create note",
            Self::CreateCard => "create card",
            Self::CreateIdentity => "create identity",
            Self::CreateSshKey(None) => "create ssh-key",
            Self::CreateSshKey(Some(fingerprint)) => {
                return write!(f, "create ssh-key {fingerprint}");
            }
            Self::Edit(fields) => return write!(f, "edit {fields}"),
            Self::Trash => "trash",
            Self::Delete => "delete",
            Self::Restore => "restore",
            Self::EmptyTrash => "empty trash",
            Self::CreateDatabase => "create database",
            Self::ChangeMasterKey => "change master key",
            Self::ChangeDatabaseSettings(None) => "change database settings",
            Self::ChangeDatabaseSettings(Some(names)) => {
                return write!(f, "change database settings: {names}");
            }
            Self::CreateFolder => "create folder",
            Self::RenameFolder => "rename folder",
            Self::MoveFolder => "move folder",
            Self::DeleteFolder => "delete folder",
            Self::TrashFolder => "trash folder",
            Self::RestoreFolder => "restore folder",
            Self::RestoreHistory => "restore history",
            Self::DeleteHistoryVersion => "delete history version",
            Self::DeleteHistory => "delete history",
            Self::Import => "import",
            Self::Export => "export",
            Self::Move(to) => return write!(f, "move to {to}"),
        };
        f.write_str(words)
    }
}

/// An [`AuditEvent`] as stored: one line of the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// When it happened, RFC 3339 in UTC: `2026-12-07T17:09:14.123Z`.
    pub time: String,
    /// What happened.
    #[serde(flatten)]
    pub event: AuditEvent,
}

/// What is wrong where the hash chain of the audit log breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditChainProblem {
    /// The line carries the hash of a predecessor other than the line before it: a line
    /// between them was edited or removed, or the line before it was edited or replaced.
    Mismatch,
    /// The line carries no hash of its predecessor, though the lines before it do: the field
    /// was cut out.
    Missing,
    /// The newest line in the files is not the one the agent wrote last: the end of the log
    /// was cut off, or replaced.
    Tail,
    /// A problem a newer agent reports and this reader does not know.
    #[serde(other)]
    Unknown,
}

/// One place where the audit log does not follow its hash chain. Each line of the log
/// carries the SHA-256 of the line before it, so an edit or a removal shows at the next
/// line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainBreak {
    /// The file: `audit.jsonl`, or a rotated `audit.jsonl.1`.
    pub file: String,
    /// The line, counted from 1 in its file. Absent for [`AuditChainProblem::Tail`], which
    /// is about the end of the log and not about one line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// What is wrong.
    pub problem: AuditChainProblem,
    /// The hash, in lowercase hex, that should have been there: the one of the line before.
    pub expected: String,
    /// The hash the line carries, or the hash of the newest line for a
    /// [`AuditChainProblem::Tail`]. Absent when there is none to show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found: Option<String>,
}

/// Receives audit records. Implementations must not block for long: the agent calls this
/// on the thread that serves the request.
pub trait AuditSink: Send + Sync {
    /// Stores one record.
    fn record(&self, event: AuditEvent);
}

/// A shared sink records like the sink itself, so the log the agent writes to can also
/// be read by whoever shows it.
impl<T: AuditSink + ?Sized> AuditSink for std::sync::Arc<T> {
    fn record(&self, event: AuditEvent) {
        (**self).record(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sink that keeps what it is given.
    #[derive(Default)]
    struct CollectingSink(std::sync::Mutex<Vec<AuditEvent>>);

    impl AuditSink for CollectingSink {
        fn record(&self, event: AuditEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn shared_sink_records_into_the_sink_it_shares() {
        let sink = std::sync::Arc::new(CollectingSink::default());
        let boxed: Box<dyn AuditSink> = Box::new(std::sync::Arc::clone(&sink));
        boxed.record(AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed));
        assert_eq!(
            *sink.0.lock().unwrap(),
            [AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)]
        );
    }

    /// Each pair is a purpose as logs written so far hold it.
    #[test]
    fn a_write_purpose_is_written_and_read_in_the_words_of_the_log() {
        for (purpose, words) in [
            (WritePurpose::Create, "create"),
            (WritePurpose::CreateNote, "create note"),
            (WritePurpose::CreateCard, "create card"),
            (WritePurpose::CreateIdentity, "create identity"),
            (WritePurpose::CreateSshKey(None), "create ssh-key"),
            (WritePurpose::CreateSshKey(Some("SHA256:0b9c")), "create ssh-key SHA256:0b9c"),
            (WritePurpose::Edit("username, password"), "edit username, password"),
            (WritePurpose::Trash, "trash"),
            (WritePurpose::Delete, "delete"),
            (WritePurpose::Restore, "restore"),
            (WritePurpose::EmptyTrash, "empty trash"),
            (WritePurpose::CreateDatabase, "create database"),
            (WritePurpose::ChangeMasterKey, "change master key"),
            (WritePurpose::ChangeDatabaseSettings(None), "change database settings"),
            (
                WritePurpose::ChangeDatabaseSettings(Some("name, cipher")),
                "change database settings: name, cipher",
            ),
            (WritePurpose::CreateFolder, "create folder"),
            (WritePurpose::RenameFolder, "rename folder"),
            (WritePurpose::MoveFolder, "move folder"),
            (WritePurpose::DeleteFolder, "delete folder"),
            (WritePurpose::TrashFolder, "trash folder"),
            (WritePurpose::RestoreFolder, "restore folder"),
            (WritePurpose::RestoreHistory, "restore history"),
            (WritePurpose::DeleteHistoryVersion, "delete history version"),
            (WritePurpose::DeleteHistory, "delete history"),
            (WritePurpose::Import, "import"),
            (WritePurpose::Export, "export"),
            (WritePurpose::Move(r#""home": started"#), r#"move to "home": started"#),
        ] {
            assert_eq!(purpose.to_string(), words, "({purpose:?}): expected the log's words");
            assert_eq!(WritePurpose::parse(words), Some(purpose), "({words:?}): expected it read");
        }
    }

    #[test]
    fn words_no_write_has_as_its_purpose_are_read_as_unknown() {
        for words in [
            "",
            "polish",
            "edit",
            "move to",
            "created",
            "create ssh-keyring",
            "change database settingsx",
            "write refused: the vault",
        ] {
            assert_eq!(WritePurpose::parse(words), None, "({words:?}): expected no purpose");
        }
    }

    #[test]
    fn a_detail_is_written_only_when_there_is_one_and_older_records_read_without_it() {
        let plain = AuditEvent::new(AuditAction::Sign, AuditOutcome::Failed);
        let line = serde_json::to_string(&plain).unwrap();
        assert!(!line.contains("detail"), "(record without detail): received {line}");
        assert_eq!(serde_json::from_str::<AuditEvent>(&line).unwrap(), plain);

        let detailed = AuditEvent {
            detail: Some("(security key): expected a touch | received: none".into()),
            ..plain
        };
        let line = serde_json::to_string(&detailed).unwrap();
        assert!(
            line.contains(r#""detail":"(security key): expected a touch | received: none""#),
            "(record with detail): received {line}"
        );
        assert_eq!(serde_json::from_str::<AuditEvent>(&line).unwrap(), detailed);
    }

    const ACTIONS: [AuditAction; 12] = [
        AuditAction::Helper,
        AuditAction::Lock,
        AuditAction::Login,
        AuditAction::Logout,
        AuditAction::Mutate,
        AuditAction::Policy,
        AuditAction::Reveal,
        AuditAction::Sign,
        AuditAction::Sync,
        AuditAction::Unlock,
        AuditAction::Write,
        AuditAction::Unknown,
    ];

    /// The codes in the first column of each table of `section`, table by table.
    fn codes_of_tables(section: &str) -> Vec<Vec<&str>> {
        section
            .split("| --- | --- |\n")
            .skip(1)
            .map(|table| {
                table
                    .lines()
                    .map_while(|line| line.strip_prefix("| `")?.split('`').next())
                    .collect()
            })
            .collect()
    }

    /// Asserts that the tables of `section` of the document hold `expected`, each code once,
    /// and that each table is sorted.
    fn assert_documented(heading: &str, next_heading: &str, expected: &[&str]) {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/command-line.md");
        let text = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
        let section = text
            .split_once(&format!("\n{heading}\n"))
            .and_then(|(_, rest)| rest.split_once(&format!("\n{next_heading}\n")))
            .map(|(section, _)| section)
            .unwrap_or_else(|| {
                panic!("({path}): expected {heading:?} before {next_heading:?} | received: neither")
            });
        let tables = codes_of_tables(section);
        for table in &tables {
            assert!(
                table.is_sorted(),
                "({path}, {heading}): expected sorted rows | received: {table:?}"
            );
        }
        let mut documented = tables.concat();
        documented.sort_unstable();
        let missing: Vec<_> = expected.iter().filter(|code| !documented.contains(code)).collect();
        let unknown: Vec<_> = documented.iter().filter(|code| !expected.contains(code)).collect();
        assert!(
            missing.is_empty() && unknown.is_empty(),
            "({path}, {heading}): expected a row for each code | received: none for {missing:?}, \
             and rows for the unknown {unknown:?}"
        );
        assert_eq!(
            documented.len(),
            expected.len(),
            "({path}, {heading}): expected each code once"
        );
    }

    #[test]
    fn the_documentation_says_what_each_reason_and_action_means() {
        assert!(AUDIT_REASONS.is_sorted(), "expected sorted reasons | received: {AUDIT_REASONS:?}");
        assert_documented("### Reasons", "### Details of some entries", AUDIT_REASONS);
        let actions: Vec<&str> = ACTIONS
            .into_iter()
            .filter(|action| *action != AuditAction::Unknown)
            .map(AuditAction::as_str)
            .collect();
        assert_documented("### Actions", "### Reasons", &actions);
    }

    #[test]
    fn a_reason_that_is_not_in_the_list_is_told_apart() {
        for (reason, unlisted) in
            [(None, None), (Some("timeout"), None), (Some("time-out"), Some("time-out"))]
        {
            let event = AuditEvent {
                reason: reason.map(str::to_owned),
                ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Denied)
            };
            assert_eq!(event.unlisted_reason(), unlisted, "(reason {reason:?})");
        }
    }

    #[test]
    fn names_are_the_ones_the_log_writes() {
        for action in ACTIONS {
            assert_eq!(
                serde_json::to_string(&action).unwrap(),
                format!("\"{}\"", action.as_str()),
                "(action {action:?}): expected the name the log writes"
            );
        }
        for outcome in [
            AuditOutcome::Allowed,
            AuditOutcome::Denied,
            AuditOutcome::Refused,
            AuditOutcome::Failed,
            AuditOutcome::Unknown,
        ] {
            assert_eq!(
                serde_json::to_string(&outcome).unwrap(),
                format!("\"{}\"", outcome.as_str()),
                "(outcome {outcome:?}): expected the name the log writes"
            );
        }
    }

    #[test]
    fn a_record_from_a_newer_agent_still_parses() {
        let newer = r#"{"time":"2026-12-08T10:00:00.000Z","action":"teleport","outcome":"postponed","subject":"work","purpose":"gate confirm → none"}"#;
        let record: AuditRecord = serde_json::from_str(newer).unwrap();
        assert_eq!(
            (record.event.action, record.event.outcome),
            (AuditAction::Unknown, AuditOutcome::Unknown),
            "(newer record): expected unknown action and outcome | received: {record:?}"
        );
        assert_eq!(record.event.subject.as_deref(), Some("work"));
        // What it knows survives a round trip; the unknown words become `unknown`.
        let again: AuditRecord =
            serde_json::from_str(&serde_json::to_string(&record).unwrap()).unwrap();
        assert_eq!(again, record);
    }

    #[test]
    fn minimal_record_serializes_to_two_fields() {
        let event = AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed);
        assert_eq!(
            serde_json::to_string(&event).unwrap(),
            r#"{"action":"lock","outcome":"allowed"}"#
        );
    }

    #[test]
    fn stored_record_puts_the_time_first_and_the_event_beside_it() {
        let record = AuditRecord {
            time: "2026-12-07T17:09:14.123Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
            },
        };
        let json = serde_json::to_string(&record).unwrap();
        assert_eq!(
            json,
            r#"{"time":"2026-12-07T17:09:14.123Z","action":"sign","outcome":"allowed","subject":"work"}"#
        );
        assert_eq!(serde_json::from_str::<AuditRecord>(&json).unwrap(), record);
    }

    #[test]
    fn a_signature_through_a_certificate_names_its_id_serial_and_authority() {
        let event = AuditEvent {
            subject: Some("work".into()),
            certificate: Some(AuditCertificate {
                key_id: "alice@example.com".into(),
                serial: 42,
                authority: "SHA256:ca".into(),
                configured: true,
            }),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
        };
        let json = serde_json::to_string(&event).unwrap();
        assert_eq!(
            json,
            r#"{"action":"sign","outcome":"allowed","subject":"work","certificate":{"key_id":"alice@example.com","serial":42,"authority":"SHA256:ca","configured":true}}"#
        );
        assert_eq!(serde_json::from_str::<AuditEvent>(&json).unwrap(), event);

        // A record written before certificates existed has none.
        let older = r#"{"action":"sign","outcome":"allowed","subject":"work"}"#;
        assert_eq!(serde_json::from_str::<AuditEvent>(older).unwrap().certificate, None);
    }

    #[test]
    fn a_chain_break_names_the_line_and_the_hash_it_expected() {
        let broken = AuditChainBreak {
            file: "audit.jsonl.1".into(),
            line: Some(12),
            problem: AuditChainProblem::Mismatch,
            expected: "aa".into(),
            found: Some("bb".into()),
        };
        let json = serde_json::to_string(&broken).unwrap();
        assert_eq!(
            json,
            r#"{"file":"audit.jsonl.1","line":12,"problem":"mismatch","expected":"aa","found":"bb"}"#
        );
        assert_eq!(serde_json::from_str::<AuditChainBreak>(&json).unwrap(), broken);

        // The end of the log has no line, and a newer agent may name a problem not known here.
        let newer = r#"{"file":"audit.jsonl","problem":"reordered","expected":"aa"}"#;
        let read: AuditChainBreak = serde_json::from_str(newer).unwrap();
        assert_eq!((read.line, read.problem, read.found), (None, AuditChainProblem::Unknown, None));
    }

    #[test]
    fn full_record_round_trips() {
        let event = AuditEvent {
            reason: Some("origin-not-allowed".into()),
            subject: Some("infra".into()),
            subject_id: Some("SHA256:abc".into()),
            purpose: Some("login root".into()),
            host: Some("web1.example.com".into()),
            origin: Some("forwarded:hop".into()),
            approval: Some("confirm".into()),
            process: Some(AuditProcess {
                pid: 7,
                name: "ssh".into(),
                executable: Some("/usr/bin/ssh".into()),
                ancestors: vec!["git".into()],
            }),
            ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(
            json.starts_with(
                r#"{"action":"sign","outcome":"refused","reason":"origin-not-allowed""#
            )
        );
        assert_eq!(serde_json::from_str::<AuditEvent>(&json).unwrap(), event);
    }
}
