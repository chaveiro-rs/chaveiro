// SPDX-License-Identifier: GPL-3.0-or-later

//! The control channel between the chaveiro daemon and its clients, the CLI and the GUI.
//!
//! A client connects to the daemon's control endpoint and sends requests, one JSON line
//! each; the daemon answers each with one JSON line, in order:
//!
//! ```text
//! -> {"version":1,"request":"ssh-lock","key":"work"}
//! <- {"response":"ssh-locked","locked":1}
//! ```
//!
//! Every request carries the protocol version. A daemon that speaks another version
//! answers with an [`ErrorCode::UnsupportedVersion`] error that names both, so an old
//! client beside a new daemon says what to update instead of failing on a missing field.
//! A request added without a change of version is one an older daemon answers with
//! [`ErrorCode::UnknownRequest`]: a client that sends it says the daemon is older.
//!
//! # Asking in the client's terminal
//!
//! A request may need a secret from the user: an unlock, a login, a field behind the
//! master password. The daemon asks in its own dialog. When no dialog can open, it may
//! ask through the client instead, if the request says `"terminal":true`: the client
//! reads the answer from the terminal it runs in. The daemon then sends [`TerminalAsk`]
//! lines before the response, and reads one [`TerminalAnswer`] after each:
//!
//! ```text
//! -> {"version":1,"terminal":true,"request":"vault-unlock"}
//! <- {"ask":"master-password","action":"unlock","subject":{"type":"vault",...}}
//! -> {"answer":"secret","secret":"..."}
//! <- {"ask":"master-password",...,"rejected":"Wrong master password. Try again."}
//! -> {"answer":"refused"}
//! <- {"response":"error","code":"not-approved",...}
//! ```
//!
//! Only a typed secret is ever asked this way, never a yes or no: any program of the user
//! can be a client, so only a secret proves that the user is there. A request without
//! the flag gets exactly one line back, as before. A daemon older than the flag ignores
//! it, like any field it does not know, and answers with one line too, so a client that
//! offers its terminal reads either an ask or the response. An ask whose kind, action or
//! subject the client does not know reads as `other`; the client should refuse it.
//!
//! The daemon speaks no language to its clients. The lines an ask has the user read before
//! answering are sent twice: as English text in [`TerminalAsk::details`], and as
//! [`TerminalDetail`] messages in [`TerminalAsk::detail_messages`], a kind with the values
//! it names, for the client to word in the language of its user. A client that reads the
//! messages shows the English line of any message it does not know; one that does not
//! shows the English lines, as before. Neither holds a secret.
//!
//! The same goes for the sentence that says why the last answer failed
//! ([`TerminalAsk::rejected`]): [`TerminalAsk::rejection`] is its [`Rejection`], and the
//! words a merge gives to what it changes, leaves out or replaces travel as [`ItemPart`]s
//! beside the English names. Whatever the client cannot read, it shows in English.
//!
//! # A step before the secret
//!
//! An ask may carry a [`TerminalAsk::confirm_word`]: the client makes the user type that
//! word before it reads the secret, and refuses unless they do. The daemon asks this where
//! typing the secret by habit would cost something, such as a vault source nobody
//! approved. The word is friction, not approval: the daemon never learns whether it was
//! typed, and a program that drives the terminal types it as easily as the secret.
//!
//! A client older than the field would read the ask as if it had none and skip the step,
//! and a client cannot be told apart from the ask it ignores. So the step is a capability
//! the client offers beside `"terminal":true`, as `"terminal_confirm":true`
//! ([`IncomingRequest::terminal_confirm`]), and the daemon sends such an ask only to a
//! client that offered it. To any other it answers the request with an error that says to
//! update, or to answer in the agent's dialog, and asks nothing.
//!
//! # Events
//!
//! A client that shows the daemon's state, such as the window, opens a second connection
//! and sends [`Request::Watch`] on it. The daemon answers [`Response::Watching`] and from
//! then on sends an [`Event`] line whenever the vault or the keys change, and reads no
//! more requests:
//!
//! ```text
//! -> {"version":1,"request":"watch"}
//! <- {"response":"watching"}
//! <- {"event":"vault","change":"locked"}
//! <- {"event":"ssh-keys"}
//! ```
//!
//! `{"event":"audit"}` says the audit log grew. It names no record and leaks nothing the
//! client could not read with [`Request::AuditTail`]; a client that lists the log reads it
//! again, and one that does not can ignore the event.
//!
//! An event says what to read again; the client reads it on its other connection. The
//! daemon keeps a few events per subscriber and closes the connection of one that falls
//! behind, and it serves a few subscriptions at once and refuses more. A client whose
//! subscription ends reads everything again before it subscribes again. A daemon older
//! than [`Request::Watch`] answers [`ErrorCode::UnknownRequest`]: such a client has to
//! poll.
//!
//! The transport (a Unix socket or a named pipe that only the user can open) is not part
//! of this crate: [`Client`] and the server functions work on any byte stream.

#![forbid(unsafe_code)]

mod client;
mod item_writes;
mod items;
mod keepass;
mod request;
mod response;
mod ssh;
mod status;
mod terminal;
mod terminal_detail;
#[cfg(test)]
mod test_support;
mod transfer;
mod wire;

pub use client::{AnswerDeadline, CallError, Client, DaemonGaveUp, InputPending, Watch};
pub use item_writes::{
    FIELD_ORDER_TOUCHED, FOLDER_FIELD, PasswordRules, VaultCard, VaultCardChanges,
    VaultCustomField, VaultIdentity, VaultIdentityChanges, VaultIdentityFields, VaultLogin,
    VaultLoginChanges, VaultNewItem, VaultNote, VaultNoteChanges, VaultWritten,
};
pub use items::{
    BROWSER_NOT_PAIRED_REASON, BROWSER_PROOF_CONTEXT, BrowserLogin, BrowserProfile, BrowserProof,
    MAX_BROWSER_PROFILE_CHARS, MAX_RUN_FIELDS, NO_LOGIN_REASON, SHORT_ITEM_ID_LENGTH,
    VaultAttachment, VaultCollection, VaultCredential, VaultCredentialQuery, VaultFieldKind,
    VaultFieldSummary, VaultFieldValue, VaultFolder, VaultFolderWritten, VaultHistory,
    VaultHistoryField, VaultHistoryVersion, VaultHistoryWritten, VaultItem, VaultItemType,
    VaultListedCard, VaultListedIdentity, VaultRunField, VaultTrashEmptied,
};
pub use keepass::{
    ApprovedVaultSource, KeepassCreated, KeepassKeyChanged, KeepassSettings,
    KeepassSettingsChanged, KeepassSettingsChanges, NewVaultSource, VaultSourceApproved,
};
pub use request::{AnswerWait, QUICK_ANSWER_WAIT, Request, RequestScope, SERVER_ANSWER_WAIT};
pub use response::{
    ControlError, ErrorCode, Event, Response, SOURCES_UNAPPROVED_REASON, VaultChange,
    sso_login_command, sso_required_reason,
};
pub use ssh::{
    CERTIFICATE_EXPIRY_WARNING_SECONDS, SignSessionStatus, SshKey, SshKeyCertificate,
    SshKeyCertificateDetails, SshKeyCertificateState, SshKeyMaterial, SshKeyPolicy,
    SshKeyPolicyEdit, SshKeySource, SshKeyState, VaultNewSshKey, VaultSshKeyChanges,
    VaultSshKeyCreated, VaultSshKeyPolicy,
};
pub use status::{
    ConfigSettings, ConfigurationStatus, DaemonStatus, MachineNote, Problem, ProblemKind,
    SettingEdit, SettingValue, SettingsAgent, SettingsUpdate, SettingsVault, SettingsWindow,
    SourceOperation, VaultKind, VaultLoginMethod, VaultQuickUnlock, VaultRow, VaultState,
    VaultStatus, VaultSupport, VaultWarning, WslCompatibility, WslListener, capabilities,
    capability,
};
pub use terminal::{
    TerminalAction, TerminalAnswer, TerminalAsk, TerminalCodeSource, TerminalSecret,
    TerminalSubject,
};
pub use transfer::{
    MAX_TRANSFER_NAMES, VaultExportFormat, VaultExportReport, VaultImportColumn, VaultImportFormat,
    VaultImportReport, VaultMergeField, VaultMergeKeep, VaultMergePick, VaultMergePreview,
    VaultMoved, VaultTransferOmission,
};
pub use wire::{
    IncomingRequest, WipingBufReader, read_request, read_terminal_answer, write_event,
    write_response, write_terminal_ask,
};

pub use chaveiro_core::explanation::Explanation;
/// What a Secure Enclave key asks of the person is written the same way on both channels:
/// one definition, the prompt contract's.
pub use chaveiro_prompt_proto::EnclaveAccess as SshEnclaveAccess;
pub use chaveiro_prompt_proto::{ItemPart, Rejection};
/// The part of an item a merge names and the reason an answer was refused travel as the
/// prompt contract has them: values with no secret, for a client to word.
pub use chaveiro_prompt_proto::{TransferCounts, TransferLeft, TransferLoss};
pub use terminal_detail::{TerminalDetail, TerminalNotMoved, TerminalPolicySetting};

pub use chaveiro_core::audit::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditEvent, AuditOutcome, AuditProcess,
    AuditRecord,
};

// A client that shows records reads their `time` back with the function the daemon writes
// it with.
pub use chaveiro_core::timestamp::{
    local_time_words, parse_rfc3339_utc, rfc3339_utc, utc_time_words,
};

/// The version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest request line the daemon reads.
pub const MAX_REQUEST_LENGTH: usize = 64 * 1024;

/// The longest response line a client reads. A vault of a few thousand items fits.
pub const MAX_RESPONSE_LENGTH: usize = 16 * 1024 * 1024;

/// The [`DaemonStatus::sealing`] of a daemon that seals secrets under a key in its own
/// memory: they are pinned, not sealed out of its reach.
pub use chaveiro_core::seal::IN_PROCESS_BACKEND as SEALING_IN_PROCESS;

/// A secret value on its way between the daemon and a client: a password, a code, a card
/// number, a passphrase typed in the client's terminal.
///
/// The JSON line it travels in is wiped by the framing of this crate, and so is the read
/// buffer of [`Client`] and [`WipingBufReader`]. A secret without escapes is copied straight
/// from the wiped line into this value. One with an escape (`\"`, `\\`, `\uXXXX`) is decoded
/// into a buffer wiped once this value has its copy; a message that is a tagged enum holds
/// the text in a `String` until its variant is known, and that `String` moves into this
/// value.
pub use chaveiro_prompt_proto::Secret as SecretText;
