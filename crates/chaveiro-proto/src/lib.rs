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

mod terminal_detail;

pub use chaveiro_core::explanation::Explanation;
/// What a Secure Enclave key asks of the person is written the same way on both channels:
/// one definition, the prompt contract's.
pub use chaveiro_prompt_proto::EnclaveAccess as SshEnclaveAccess;
pub use chaveiro_prompt_proto::{ItemPart, Rejection};
/// The part of an item a merge names and the reason an answer was refused travel as the
/// prompt contract has them: values with no secret, for a client to word.
pub use chaveiro_prompt_proto::{TransferCounts, TransferLeft, TransferLoss};
pub use terminal_detail::{TerminalDetail, TerminalNotMoved, TerminalPolicySetting};

use std::fmt;
use std::io::{self, BufRead, Read, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

pub use chaveiro_core::audit::{
    AuditAction, AuditChainBreak, AuditChainProblem, AuditEvent, AuditOutcome, AuditProcess,
    AuditRecord,
};
// Every line is decoded through it: `serde_json::from_slice` would leave the text of a
// secret with an escape in a buffer it frees unwiped.
use chaveiro_prompt_proto::wiped_line::{self, LineLimit};
use chaveiro_prompt_proto::{KeySource, wiped_json};
// A client that shows records reads their `time` back with the function the daemon writes
// it with.
pub use chaveiro_core::timestamp::{
    local_time_words, parse_rfc3339_utc, rfc3339_utc, utc_time_words,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The version this crate speaks.
pub const PROTOCOL_VERSION: u32 = 1;

/// The longest request line the daemon reads.
pub const MAX_REQUEST_LENGTH: usize = 64 * 1024;

/// The longest response line a client reads. A vault of a few thousand items fits.
pub const MAX_RESPONSE_LENGTH: usize = 16 * 1024 * 1024;

/// What a client asks of the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case")]
pub enum Request {
    /// How the daemon is doing.
    Status,
    /// The SSH keys, each with its state and policy.
    SshKeys,
    /// Locks one SSH key, or all of them.
    SshLock {
        /// The configured name of the key. `None` locks every key.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<String>,
    },
    /// Unlocks an SSH key file now, so that later signatures find it unlocked. The daemon
    /// asks for the passphrase in its dialog, or in the client's terminal when no dialog
    /// can open and the request offers it. The answer comes when the question ends.
    SshUnlock {
        /// The configured name of the key.
        key: String,
        /// How long to keep the key, as in the configuration: `15m`, `8h`, `session`.
        /// Only a time shorter than the key's policy allows changes anything. `None`
        /// keeps it as the policy says.
        #[serde(default, rename = "for", skip_serializing_if = "Option::is_none")]
        keep_for: Option<String>,
    },
    /// Changes the policy of an SSH key. The daemon validates `policy` as it validates its
    /// configuration, asks the user in its own dialog, never in a terminal and never on a
    /// window's say-so, then writes the change into the configuration file and reloads it.
    /// A change that loosens the key asks for its passphrase or the master password when
    /// the key has one. A vault key's entry may only tighten what the item carries.
    ///
    /// Only a daemon that fills [`SshKey::policy_edit`] knows this request; an older one
    /// answers [`ErrorCode::UnknownRequest`].
    SshSetPolicy {
        /// The name the key is served under.
        key: String,
        /// The whole policy the key should have, as [`Request::SshKeys`] reports one.
        policy: SshKeyPolicy,
    },
    /// Makes an ECDSA P-256 key in the computer's TPM and serves it under `name`: the daemon
    /// asks the user in its own dialog, makes the key in the TPM (Windows' Platform Crypto
    /// Provider, or on Linux a key wrapped by the TPM's storage key) with export policy
    /// none, reads the policy back, and writes a `[keys.<name>]` entry
    /// with `source = "tpm"`, the provider's name for the key and the public key into its
    /// configuration file. The private half never leaves the TPM and the entry holds no
    /// secret.
    ///
    /// The PIN is typed in the dialog, never sent here: `pin` only says the key wants one.
    /// Refused where the computer has no TPM 2.0 the agent may use, and on a system that is
    /// neither Windows nor Linux.
    /// Answered with [`Response::SshTpmCreated`]. Only a daemon that reports
    /// [`SshKeySource::Tpm`] knows this request; an older one answers
    /// [`ErrorCode::UnknownRequest`].
    SshTpmCreate {
        /// The name the key is served under: the entry's name in the configuration.
        name: String,
        /// The key wants a PIN for each signature. The dialog asks for it, twice.
        #[serde(default, skip_serializing_if = "is_false")]
        pin: bool,
    },
    /// Deletes the TPM key served under `name` from the TPM and removes its entry from the
    /// configuration file, after the user approves in the daemon's own dialog. Nothing can
    /// make the key again. Answered with [`Response::SshTpmDeleted`].
    SshTpmDelete {
        /// The name the key is served under.
        name: String,
    },
    /// Makes an ECDSA P-256 key in the Secure Enclave of this Mac and serves it under `name`:
    /// the daemon asks the user in its own dialog, makes the key with the access control
    /// `access` names, loads it back from its wrapped blob, and writes a `[keys.<name>]`
    /// entry with `source = "secure-enclave"`, the blob and the public key into its
    /// configuration file. The private half never leaves the chip, and the blob opens
    /// nothing on another Mac.
    ///
    /// Refused on a Mac without a Secure Enclave and on a system that is not macOS. Answered
    /// with [`Response::SshEnclaveCreated`]. Only a daemon that reports
    /// [`SshKeySource::SecureEnclave`] knows this request; an older one answers
    /// [`ErrorCode::UnknownRequest`]. The key is removed with [`Request::SshTpmDelete`],
    /// which the daemon answers for any key of a device it holds an entry for.
    SshEnclaveCreate {
        /// The name the key is served under: the entry's name in the configuration.
        name: String,
        /// What each signature asks of the person.
        access: SshEnclaveAccess,
    },
    /// Adds a `[keys.<name>]` entry for the key file at `path` to the configuration file
    /// and serves it. The daemon reads the file, asks in its own dialog about anything the
    /// entry loosens, as for [`Request::Reload`], and writes the entry keeping the rest of
    /// the file. Answered with [`Response::SshKeyAdded`]. A daemon older than this request
    /// answers [`ErrorCode::UnknownRequest`].
    SshAdd {
        /// The entry's name.
        name: String,
        /// The key file, absolute or starting with `~/`.
        path: String,
        /// The entry's `gate`; the default when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gate: Option<String>,
        /// The entry's `retain`; the default of the gate when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retain: Option<String>,
        /// The entry's `origins`; the default when empty.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        origins: Vec<String>,
        /// The file has no passphrase and the user accepts that.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_unencrypted: bool,
    },
    /// Reads the configuration and the keys again.
    Reload,
    /// The settings of the configuration in force outside the keys: the agent's, the
    /// window's and each vault's, answered with [`Response::Settings`]. Asks nothing. A
    /// daemon older than this request answers [`ErrorCode::UnknownRequest`], as for
    /// [`Request::SettingsSet`].
    Settings,
    /// Changes settings outside the keys. The daemon writes them into its configuration
    /// file, keeping its comments, and loads it, as for [`Request::SshSetPolicy`]. What the
    /// change loosens is asked about as a loosening [`Request::Reload`] is, in the daemon's
    /// own dialog only; a change that loosens nothing is written at once. Answered with
    /// [`Response::SettingsSet`].
    SettingsSet {
        /// The settings to change, each named as the file names it.
        settings: Vec<SettingEdit>,
    },
    /// The newest records of the audit log, oldest first.
    AuditTail {
        /// How many records at most.
        limit: u32,
    },
    /// Checks the hash chain of the whole audit log: each line carries the hash of the one
    /// before it, and an edit or a removal breaks the chain at the next line. The daemon
    /// reads every file it keeps, so ask when a person wants to know, not at every
    /// [`Event::Audit`].
    AuditVerify,
    /// How the vault is doing.
    VaultStatus,
    /// Unlocks the vault. The daemon asks the user for the master password in a dialog of
    /// its own, or in the client's terminal when no dialog can open and the request
    /// offers it. The answer comes when the question ends.
    VaultUnlock,
    /// Locks the vault, and with it every SSH key it holds.
    VaultLock,
    /// Logs in to the vault's account on this device: the vault is downloaded and
    /// unlocked. The daemon asks for the master password, and for a code when the server
    /// wants one, as for [`Request::VaultUnlock`]. The answer comes when they end.
    VaultLogin {
        /// The account. `None` takes the one of the configuration, or the one this device
        /// already holds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
        /// Go on when the server offers weaker key derivation settings than this device
        /// knows for the account, or other ones. Only for an account whose settings were
        /// changed on purpose: a server that lies about them gets a password hash that is
        /// cheaper to guess.
        #[serde(default, skip_serializing_if = "is_false")]
        accept_kdf_change: bool,
    },
    /// Logs in with a personal API key, for a machine where the second step cannot be
    /// answered: the key replaces the email, the master password hash and the second step.
    /// The daemon then asks for the master password as for [`Request::VaultUnlock`], since
    /// the key does not decrypt the vault. It keeps the key in the system's credential
    /// store to renew the session, until [`Request::VaultLogout`].
    ///
    /// Both halves travel on this one line, which this crate wipes; see [`SecretText`]. A
    /// daemon older than this request answers [`ErrorCode::UnknownRequest`].
    VaultLoginApiKey {
        /// `user.<uuid>`.
        client_id: SecretText,
        /// The key's secret.
        client_secret: SecretText,
        /// As for [`Request::VaultLogin`].
        #[serde(default, skip_serializing_if = "is_false")]
        accept_kdf_change: bool,
    },
    /// Log in with single sign-on: the agent opens the server's sign-in page in the
    /// browser, waits for it to come back to loopback, then asks for the master password
    /// in its dialog.
    VaultLoginSso {
        /// The organization's SSO identifier. The official server requires it;
        /// Vaultwarden ignores it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        organization: Option<String>,
        /// As for [`Request::VaultLogin`].
        #[serde(default, skip_serializing_if = "is_false")]
        accept_kdf_change: bool,
    },
    /// Removes the account from this device: its offline copy, its session and the API
    /// key it logged in with.
    VaultLogout,
    /// Brings the vault from the server now. The daemon also does it by itself, after
    /// each unlock and at an interval. The vault has to be unlocked.
    VaultSync,
    /// What quick unlock is doing on this device, answered with
    /// [Response::VaultQuickUnlock]. Asks nothing. A daemon older than the quick unlock
    /// requests answers [ErrorCode::UnknownRequest].
    VaultQuickUnlockStatus,
    /// Turns quick unlock on: the vault then unlocks with Windows Hello, until the master
    /// password is needed again. The vault has to be unlocked. The daemon's own dialog
    /// shows what the user gives up, takes the master password and has Windows Hello make
    /// the credential; it never asks in a terminal. Answered with
    /// [Response::VaultQuickUnlock].
    VaultQuickUnlockEnable,
    /// Turns quick unlock off and deletes the Windows Hello credential. Asks nothing, as
    /// it only takes a way in away. Answered with [Response::VaultQuickUnlock].
    VaultQuickUnlockDisable,
    /// The items of the vault, without the deleted ones and without any secret. A locked
    /// vault is unlocked first: the daemon asks for the master password as for
    /// [`Request::VaultUnlock`], unless `prompt` is false.
    VaultItems {
        /// Only the items whose name, subtitle or URIs hold every word of this text, in
        /// any order and any case.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        search: Option<String>,
        /// Whether a locked vault may open the dialog for the master password. False is
        /// for a fetch nobody clicked for, such as a window that refreshes its list on its
        /// own: a locked vault then answers [`ErrorCode::VaultLocked`] at once. A daemon
        /// older than this field ignores it and asks, so such a client asks only for the
        /// items of a vault it saw unlocked.
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Fields of vault items for one program the client is about to start with them in its
    /// environment. The fields are released all together or not at all: one dialog names
    /// the program and each field, and approves the secret ones as `[vault].cli_gate` says.
    /// An item with the master password re-prompt asks for the password.
    VaultRun {
        /// The program's file, for the dialog and the audit log.
        program: String,
        /// What it is to get.
        fields: Vec<VaultRunField>,
    },
    /// The user name and password of the one login whose URI matches a protocol and host,
    /// for a Git credential helper. The password is released as [`Request::VaultGet`]
    /// releases one; a locked vault asks for the master password.
    VaultCredential {
        /// What the login has to match.
        query: VaultCredentialQuery,
    },
    /// One field of one item. A secret field is released as `[vault].cli_gate` says; a
    /// locked vault asks for the master password instead, and typing it is the approval.
    VaultGet {
        /// The item's id, the first [`SHORT_ITEM_ID_LENGTH`] or more characters of it, or
        /// the item's name in any case.
        item: String,
        /// `password`, `totp`, `notes` and the like, or the name of a custom field.
        field: String,
        /// Whether the request may open a dialog. False is for a fetch nobody clicked
        /// for, such as the next code of a TOTP field already on screen: a locked vault
        /// then answers [`ErrorCode::VaultLocked`], and a field the gate would ask about
        /// [`ErrorCode::NotApproved`], both with the reason `not-asked` and without a
        /// dialog.
        /// A daemon older than this field ignores it and asks.
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Creates a login item in the vault, then syncs. The vault has to be unlocked. The
    /// daemon asks the user in its dialog first, whatever `[vault].cli_gate` says, and the
    /// master password when the gate or a terminal wants it.
    ///
    /// The secrets travel on this line, which this crate wipes; see [`SecretText`]. A
    /// daemon older than this request answers [`ErrorCode::UnknownRequest`], as for
    /// [`Request::VaultEditLogin`], [`Request::VaultTrash`] and
    /// [`Request::VaultGeneratePassword`].
    VaultCreateLogin {
        /// The new item.
        login: VaultLogin,
    },
    /// Changes the fields of a login item that `changes` sets and keeps the rest, then
    /// syncs. Asked about as [`Request::VaultCreateLogin`] is.
    VaultEditLogin {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// What changes.
        changes: VaultLoginChanges,
    },
    /// Moves a login item to the vault's trash, from where the web vault can restore it,
    /// then syncs. Asked about as [`Request::VaultCreateLogin`] is.
    VaultTrash {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
    },
    /// Creates an SSH key item in the vault, then syncs; the agent serves the key at once.
    /// Asked about as [`Request::VaultCreateLogin`] is. A generated key is made by the
    /// daemon after the user approves, so a denied request makes no key; an imported one
    /// travels unencrypted on this line, which this crate wipes (see [`SecretText`]): the
    /// client decrypts a key file itself. A daemon older than this request answers
    /// [`ErrorCode::UnknownRequest`].
    VaultCreateSshKey {
        /// The new item.
        key: VaultNewSshKey,
    },
    /// Changes what `changes` sets on an SSH key item and keeps the rest, then syncs: its
    /// name, folder, notes and the policy it carries in its `chaveiro.*` fields. The key
    /// itself is never touched. Asked about as [`Request::VaultCreateLogin`] is; the dialog
    /// lists each policy change as [`Request::SshSetPolicy`] words it. A KeePass database
    /// takes it; an account refuses an SSH key item edit. A daemon older than this request
    /// answers [`ErrorCode::UnknownRequest`], so a client offers it only to a daemon whose
    /// [`DaemonStatus::capabilities`] list `vault-edit-ssh-key`.
    VaultEditSshKey {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// What changes.
        changes: VaultSshKeyChanges,
    },
    /// Creates a secure note, then syncs. Asked about as [`Request::VaultCreateLogin`] is.
    /// A daemon older than this request, and than the other note, card, identity and
    /// restore requests, answers [`ErrorCode::UnknownRequest`].
    VaultCreateNote {
        /// The new item.
        note: VaultNote,
    },
    /// Changes what `changes` sets on a secure note and keeps the rest, then syncs.
    VaultEditNote {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// What changes.
        changes: VaultNoteChanges,
    },
    /// Creates a card, then syncs. The number and the code travel as [`SecretText`].
    VaultCreateCard {
        /// The new item.
        card: VaultCard,
    },
    /// Changes what `changes` sets on a card and keeps the rest, then syncs.
    VaultEditCard {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// What changes.
        changes: VaultCardChanges,
    },
    /// Creates an identity, then syncs. The social security, passport and licence numbers
    /// travel as [`SecretText`].
    VaultCreateIdentity {
        /// The new item.
        identity: VaultIdentity,
    },
    /// Changes what `changes` sets on an identity and keeps the rest, then syncs.
    VaultEditIdentity {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// What changes.
        changes: VaultIdentityChanges,
    },
    /// Brings an item back from the trash, then syncs. `item` is looked up among the
    /// trashed items only. Asked about as [`Request::VaultCreateLogin`] is.
    VaultRestore {
        /// The trashed item, named as [`Request::VaultGet`] names one.
        item: String,
    },
    /// Deletes a trashed item of a server account for good, then syncs; nothing restores
    /// it. `item` is looked up among the trashed items only. The dialog says so and starts
    /// on the answer that keeps it. Answered with [`Response::VaultWritten`], with
    /// [`VaultWritten::deleted_for_good`] set. An item of an organization and a KeePass
    /// database are refused.
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`], so a client
    /// offers it only to a daemon whose [`DaemonStatus::capabilities`] list `vault-delete`.
    VaultDelete {
        /// The trashed item, named as [`Request::VaultGet`] names one.
        item: String,
    },
    /// The items outside the trash that hold every word of `search`, in any order and
    /// case, in their name, subtitle, URIs, notes or custom fields shown as text, answered
    /// with [`Response::VaultItems`]: which items match, never the text that matched. A
    /// search of notes and fields tells something about secrets, so it is asked as
    /// `[vault].cli_gate` asks for a secret field. Hidden fields are not searched, nor the
    /// notes and fields of an item with the master password re-prompt.
    ///
    /// A daemon older than the request answers [`ErrorCode::UnknownRequest`], so a search
    /// of names alone is never mistaken for this one. Its wire name is `vault-search`.
    VaultSearch {
        /// The words.
        search: String,
        /// As for [`Request::VaultItems`]; `false` also refuses where `cli_gate` would
        /// open a dialog.
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// The items in the trash, as [`Request::VaultItems`] lists the others, and answered
    /// with [`Response::VaultItems`].
    VaultTrashed {
        /// As for [`Request::VaultItems`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        search: Option<String>,
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// A random password made to `rules`. Needs no vault and asks nothing.
    VaultGeneratePassword {
        /// What the password is made of.
        #[serde(default)]
        rules: PasswordRules,
    },
    /// Creates an empty KeePass database (KDBX 4) at `path`, which must not exist yet.
    /// Needs no vault. The daemon asks for the new master password twice in its dialog, or
    /// in the client's terminal when no dialog can open, and never takes it on this line.
    /// Answered with [`Response::KeepassCreated`].
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`], as for
    /// [`Request::VaultKeepassChangeKey`].
    VaultKeepassCreate {
        /// Where the database goes, as an absolute path.
        path: String,
        /// A key file the database also needs, as an absolute path. One that does not exist
        /// is made, with a random key; one that does is used as it is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
    },
    /// Adds `[vault]` to a configuration that names no vault and opens it, without a
    /// restart. The daemon asks in its own dialog first, as a reload that adds a vault
    /// does, and writes nothing unless it is approved. Answered with
    /// [`Response::VaultSetUp`].
    VaultSetup {
        /// What the vault reads.
        source: NewVaultSource,
    },
    /// Changes the master key of the KeePass database the daemon holds as its vault, which
    /// has to be unlocked. The daemon asks for the current master password, then for the
    /// new one twice unless `keep_password`. The file is saved under the new key as any
    /// write saves it, and the old key opens it no more. Answered with
    /// [`Response::KeepassKeyChanged`].
    VaultKeepassChangeKey {
        /// The key file the database needs from now on, as an absolute path: made when it
        /// does not exist, as for [`Request::VaultKeepassCreate`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
        /// The database needs no key file any more.
        #[serde(default, skip_serializing_if = "is_false")]
        remove_key_file: bool,
        /// The master password stays; only the key file changes.
        #[serde(default, skip_serializing_if = "is_false")]
        keep_password: bool,
    },
    /// Creates the items of a file in the vault the request names, which has to be unlocked
    /// and written. The daemon reads the file itself, so no value crosses this channel. One
    /// dialog approves the whole import with its counts, and everything is written at once:
    /// one `POST /api/ciphers/import` to a server, one save of a KeePass database. Folders
    /// are made as needed. Answered with [`Response::VaultImport`].
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`].
    VaultImport {
        /// The file, as an absolute path.
        file: String,
        /// How to read it.
        format: VaultImportFormat,
        /// Which CSV column each field comes from; empty to recognise the usual headers.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        columns: Vec<VaultImportColumn>,
        /// Create the items the vault already has as well. Without it, an item with the
        /// same type, name, user name and URIs as one in the vault is left out.
        #[serde(default, skip_serializing_if = "is_false")]
        duplicates: bool,
        /// Report what would be created and write nothing.
        #[serde(default, skip_serializing_if = "is_false")]
        dry_run: bool,
        /// With `dry_run`, ask for the password of a protected file. Without it such a file
        /// is answered with [`VaultImportReport::needs_password`] and nothing is asked.
        #[serde(default, skip_serializing_if = "is_false")]
        prompt: bool,
    },
    /// Writes the items of the vault to a new file, private to the user; an existing file
    /// is never replaced. Organization items and items in the trash are left out. The
    /// daemon asks for the master password, and then, unless `unencrypted`, for the
    /// password of the file. Answered with [`Response::VaultExport`].
    VaultExport {
        /// The absolute path of the file to make.
        file: String,
        /// What kind of file.
        format: VaultExportFormat,
        /// Write a Bitwarden JSON export that is not encrypted.
        #[serde(default, skip_serializing_if = "is_false")]
        unencrypted: bool,
    },
    /// Moves an item of the vault the request names (see [`Client::name_vault`]) to the
    /// vault `to`, as a new item there. Both vaults have to be unlocked and written. The
    /// daemon reads the item, its secrets included, and writes it itself: no client ever
    /// holds them. One dialog asks for the whole move, as strictly as the stricter vault's
    /// `cli_gate` wants, and names both vaults. The daemon then writes the new item, reads it
    /// back, and only once it reads back as written moves the original to the trash of its
    /// vault (or deletes it, from a KeePass database without a recycle bin, as the dialog
    /// says). A failure after the new item is written leaves the item in both vaults, and the
    /// error says so and names both. Answered with [`Response::VaultMoved`].
    ///
    /// What the target cannot hold as it is (attachments, passkeys, a checkbox field in a
    /// KeePass database) is refused before the dialog. A daemon older than this request
    /// answers [`ErrorCode::UnknownRequest`], so a client offers a move only to a daemon
    /// whose [`DaemonStatus::capabilities`] list `vault-move`.
    ///
    /// With `into`, the item is merged into that item of the vault `to` instead of becoming a
    /// new one: fields only one of the two has are added to the target, equal values are kept
    /// once, and `picks` decide each field the two hold differently. The dialog names the
    /// target item and the fields that change, never a value; the daemon then reads both
    /// items again and refuses the merge with the reason `conflict` if either changed since
    /// the dialog. A password the target gives up goes to its history, and so does the
    /// source's when the target's stays. The original is trashed only once the target reads
    /// back as merged; a failure after the target was written leaves the original in place,
    /// and the error says so. [`VaultMoved::merged`] marks the answer of a merge.
    ///
    /// A login merges into a login, a secure note into a secure note, a card into a card, an
    /// identity into an identity and an SSH key item into an SSH key item, and only two SSH
    /// key items that hold the same private key and the same `chaveiro.*` policy merge: the
    /// target keeps its key, and its notes and custom fields are what merge. The value of a
    /// secret field (card number, security code, social security, passport or licence
    /// number, a hidden custom field) the pick does not keep is never dropped: it stays in
    /// the item as a hidden field named after the field and the vault it came from. Any
    /// other item pair is refused as `not-mergeable`.
    ///
    /// A daemon older than the merge ignores `into` and `picks` and moves the item as a new
    /// one, so a client sends them only to a daemon whose [`DaemonStatus::capabilities`]
    /// list `vault-merge-preview`.
    VaultMove {
        /// The item, named as [`Request::VaultGet`] names one.
        item: String,
        /// The vault it goes to, by its name in the configuration.
        to: String,
        /// The item of `to` to merge into, named as [`Request::VaultGet`] names one; absent
        /// for a move as a new item.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        into: Option<String>,
        /// What to keep of each field the two items hold differently. A field with a
        /// difference needs one, and a field without is refused (`invalid-pick`). Only with
        /// `into`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        picks: Vec<VaultMergePick>,
    },
    /// What a merge of `item` into the item `into` of the vault `to` would hold: the fields
    /// of both and where each differs, answered with [`Response::VaultMergePreview`]. Both
    /// vaults have to be unlocked. It opens no dialog, and no value is in the answer, so a
    /// window can build its merge view without holding a secret of either item: a secret
    /// shows only as the same or as differing.
    ///
    /// Refused as `vault-move` refuses a merge before its dialog (`not-carried`,
    /// `not-mergeable`, and the rest), so a client learns before it asks the user.
    VaultMergePreview {
        /// The item to merge, named as [`Request::VaultGet`] names one.
        item: String,
        /// The vault holding the item to merge into.
        to: String,
        /// The item of `to`, as for [`Request::VaultMove`].
        into: String,
    },
    /// The collections of the account's organizations that this member may add items to,
    /// answered with [`Response::VaultCollections`]; empty for an account in no
    /// organization and for a KeePass database. A locked vault is unlocked first, unless
    /// `prompt` is false, as for [`Request::VaultItems`].
    ///
    /// A daemon older than the organization items answers [`ErrorCode::UnknownRequest`], so
    /// a client offers them only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-create-in-collections`.
    VaultCollections {
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Creates an item of an organization in some of its collections, then syncs:
    /// everybody with access to those collections gets it. Asked about as
    /// [`Request::VaultCreateLogin`] is; the dialog names the organization and the
    /// collections. Answered with [`Response::VaultWritten`].
    ///
    /// A collection the server did not say this member may write to is refused before any
    /// dialog. A daemon older than this request answers [`ErrorCode::UnknownRequest`] and
    /// saves nothing, so the item is never saved as a personal one instead.
    VaultCreateInCollections {
        /// The organization, by name or id.
        organization: String,
        /// Its collections the item goes in, by name or id; at least one.
        collections: Vec<String>,
        /// The new item. Its folder and favorite mark are this member's own.
        item: VaultNewItem,
    },
    /// The folders of a vault, empty ones and the ones in a KeePass recycle bin
    /// included, answered with [`Response::VaultFolders`]. A locked vault is unlocked
    /// first, unless `prompt` is false, as for [`Request::VaultItems`]. An account on a
    /// server answers an error: it has no folder to change from here.
    ///
    /// A daemon older than the folder requests answers [`ErrorCode::UnknownRequest`], so a
    /// client offers them only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-folders`.
    VaultFolders {
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Make a folder. Asked about and answered as [`Request::VaultFolderRename`].
    VaultFolderCreate {
        /// Its name. Only an account's may hold a slash.
        name: String,
        /// The folder of a KeePass database it goes into, as for
        /// [`Request::VaultFolderRename`]; `None` for the top level.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
    },
    /// Renames a folder of the KeePass database, which has to be unlocked. The dialog asks
    /// first, as for any write; the answer is [`Response::VaultFolderWritten`]. The folder's
    /// items and subfolders stay in it, and an item's id does not change.
    ///
    /// A name that a sibling of the folder has already (a path would then name two
    /// folders), one with a `/` in it and an empty one are refused before the dialog.
    VaultFolderRename {
        /// The folder, by its path below the root group, with `/` between the names, as
        /// [`VaultFolder::path`] gives it: outside the recycle bin.
        folder: String,
        /// Its new name, one name and not a path.
        name: String,
    },
    /// Moves a folder of the KeePass database, with everything in it, into another folder or
    /// to the top level. Asked about and answered as [`Request::VaultFolderRename`].
    VaultFolderMove {
        /// The folder, as for [`Request::VaultFolderRename`].
        folder: String,
        /// The folder it goes into, as `folder` names one; `None` for the top level, the
        /// root group. Not the folder itself or one under it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
    },
    /// Removes a folder of the KeePass database with everything in it: to the recycle bin
    /// when the database has one turned on, for good (recording a deleted object for each
    /// item and folder) when it has not. The dialog says which before it asks. A folder
    /// that a configured SSH key would stop being served from is refused. Asked about and
    /// answered as [`Request::VaultFolderRename`].
    VaultFolderRemove {
        /// The folder, as for [`Request::VaultFolderRename`].
        folder: String,
    },
    /// Brings a folder back out of the recycle bin: to the folder it was removed from when
    /// the file records one, else to the top level. Asked about and answered as
    /// [`Request::VaultFolderRename`].
    VaultFolderRestore {
        /// The folder, by its path below the recycle bin, as [`VaultFolder::path`] gives it
        /// for a folder with `trashed` set.
        folder: String,
    },
    /// Approves, at the client's terminal, the vault sources that the configuration
    /// baseline does not name, on a device where no dialog can open. The vault is the one the
    /// request head names (the default one without it). Needs a baseline whose
    /// authentication code this run verified through an unlock of the vault whose key sealed
    /// it, and a terminal; the daemon names every vault and source it would approve and asks
    /// for the master password of that sealing vault, never taking it on this line. Answered
    /// with [`Response::VaultSourceApproved`].
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`].
    VaultApproveSource,
    /// Deletes what is in the trash for good. A KeePass database loses everything in its
    /// recycle bin, and records a deleted object for each item and folder so that a client
    /// syncing the file does not bring them back. A server account that lists
    /// `vault-delete` loses its own trashed items; those of an organization stay, and
    /// [`VaultTrashEmptied::left`] counts them. The vault has to be unlocked. The dialog says how many items and
    /// folders go, and starts on the answer that keeps them; the answer is
    /// [`Response::VaultTrashEmptied`]. An empty bin is refused before the dialog. A daemon
    /// without `vault-delete` refuses an account on a server.
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`], so a client
    /// offers it only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-trash-empty`.
    VaultTrashEmpty,
    /// The earlier versions of an item, oldest first, answered with
    /// [`Response::VaultHistory`]: when each was saved and which fields it differs from the
    /// item in, never what those fields held. A locked vault is unlocked first, unless
    /// `prompt` is false, as for [`Request::VaultItems`]. For an account on a server the
    /// versions are the entries of the item's password history, each dated when it was
    /// replaced and differing in the password; [`Request::VaultHistoryPassword`] releases
    /// one.
    ///
    /// A daemon older than the history requests answers [`ErrorCode::UnknownRequest`], so a
    /// client offers them only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-history`.
    VaultHistory {
        /// The item, by id, a prefix of it or its name, as for [`Request::VaultGet`].
        item: String,
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Releases one entry of the password history of an item of an account on a server,
    /// answered with [`Response::VaultField`], behind the gate of a password as
    /// [`Request::VaultGet`] is. The entry may be an earlier value of a hidden field,
    /// which clients write as `name: value`.
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`], so a client
    /// offers it only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-history-password`.
    VaultHistoryPassword {
        /// The item, as for [`Request::VaultHistory`].
        item: String,
        /// The entry, as [`VaultHistoryVersion::number`] gives it.
        number: u32,
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Releases one file attached to an item, answered with [`Response::VaultField`] whose
    /// value is the file in base64, behind the gate of a password as [`Request::VaultGet`]
    /// is. The item's [`VaultItem::attachments`] name them. A file larger than the daemon
    /// hands out (10 MiB) is refused.
    ///
    /// A daemon older than this request answers [`ErrorCode::UnknownRequest`], so a client
    /// offers it only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-attachment-get`.
    VaultAttachmentGet {
        /// The item, as for [`Request::VaultGet`].
        item: String,
        /// The attachment, by its name or its id.
        attachment: String,
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Brings an earlier version of an item of the KeePass database back: the item takes its
    /// fields, and the item as it is now goes into the history, so that restoring again
    /// undoes it. The dialog names the fields that change, and asks first, as for any write;
    /// the answer is [`Response::VaultHistoryWritten`]. A version the item already equals is
    /// refused before the dialog.
    VaultHistoryRestore {
        /// The item, as for [`Request::VaultHistory`].
        item: String,
        /// The version, as [`VaultHistoryVersion::number`] gives it.
        number: u32,
    },
    /// Deletes one earlier version of an item of the KeePass database, or all of them with
    /// no `number`, for good: the passwords in them go too. The dialog says which and asks
    /// first, starting on the answer that keeps them; the answer is
    /// [`Response::VaultHistoryWritten`]. The item itself is not changed.
    VaultHistoryRemove {
        /// The item, as for [`Request::VaultHistory`].
        item: String,
        /// The version, as [`VaultHistoryVersion::number`] gives it; `None` for every one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        number: Option<u32>,
    },
    /// The settings of the KeePass database the daemon holds as its vault, answered with
    /// [`Response::VaultKeepassSettings`]: the format, key derivation, cipher, compression,
    /// name, description, recycle bin and history limits, and no secret. A locked vault is
    /// unlocked first, unless `prompt` is false, as for [`Request::VaultItems`]. An account
    /// on a server answers an error.
    ///
    /// A daemon older than the settings requests answers [`ErrorCode::UnknownRequest`], so
    /// a client offers them only to a daemon whose [`DaemonStatus::capabilities`] list
    /// `vault-keepass-settings`.
    VaultKeepassSettings {
        /// As for [`Request::VaultItems`].
        #[serde(default = "is_asked_by_default", skip_serializing_if = "is_true")]
        prompt: bool,
    },
    /// Changes settings of the KeePass database the daemon holds as its vault, which has to
    /// be unlocked. The dialog lists each change with its value before and after and asks
    /// first, as for any write; the answer is [`Response::VaultKeepassSettingsChanged`]. A
    /// key derivation change that makes the master password cheaper to guess (less memory,
    /// fewer passes or lanes, Argon2d for Argon2id, AES-KDF for Argon2, fewer AES rounds)
    /// asks for the master password in the dialog instead of a click. A request that
    /// changes nothing, or a value out of range, is refused before the dialog.
    VaultKeepassSettingsSet {
        /// What to change.
        changes: KeepassSettingsChanges,
    },
    /// Asks for the bytes a browser profile signs to prove which one it is: see
    /// [`BrowserProof`]. They are this connection's, so a signature seen on one is worth
    /// nothing on another. Answered with [`Response::BrowserChallenge`]. A daemon older than
    /// the browser requests answers each with [`ErrorCode::UnknownRequest`].
    BrowserChallenge,
    /// Pairs a browser profile with the vault, so that its extension may list and fill
    /// logins. The daemon asks in its own dialog, never in a terminal, whatever
    /// `[vault].cli_gate` says; a locked vault is unlocked first. Answered with
    /// [`Response::BrowserPaired`]. Pairing the same key again gives it the new name.
    BrowserPair {
        /// The profile's key.
        proof: BrowserProof,
        /// What the user calls the profile, such as `Firefox (Personal)`: at most
        /// [`MAX_BROWSER_PROFILE_CHARS`] characters.
        profile: String,
    },
    /// The logins that belong to a page, without a secret, for a paired profile. Never opens
    /// a dialog: a locked vault answers [`ErrorCode::VaultLocked`].
    BrowserLogins {
        /// The profile's key.
        proof: BrowserProof,
        /// The address of the page.
        page: String,
    },
    /// The user name and password of one login, for a page it belongs to and a paired
    /// profile. The first fill of a login on a site asks in the daemon's dialog, and allows
    /// that profile to fill it there again until the vault locks. An item with the master
    /// password re-prompt, and `cli_gate = "master"`, ask for the password every time.
    /// Answered with [`Response::VaultCredential`].
    BrowserFill {
        /// The profile's key.
        proof: BrowserProof,
        /// The address of the page.
        page: String,
        /// The item's whole id.
        item: String,
    },
    /// The browser profiles paired with the vault. Answered with
    /// [`Response::BrowserProfiles`].
    BrowserProfiles,
    /// Ends the pairing of the profile called `profile`, and what it was allowed to fill.
    /// Asks nothing, but a locked vault is unlocked first: its key seals the pairings.
    /// Answered with [`Response::BrowserRevoked`].
    BrowserRevoke {
        /// The profile's name, in any case.
        profile: String,
    },
    /// Locks every key and ends the daemon.
    Stop,
    /// Turns the connection into a subscription: after [`Response::Watching`] the daemon
    /// sends an [`Event`] line whenever something a client shows changed, and reads no
    /// more requests. See [Events](self#events).
    Watch,
    /// Opens the daemon's own window: the daemon starts `chaveiro-gui` from beside its own
    /// executable, or raises the one it started. One window at a time.
    OpenWindow,
    /// Sent by the daemon's own window as it hides in the tray after it held a secret: the
    /// daemon starts a new window, hidden in the tray, and takes it for its window in place
    /// of the sender, which then ends. The new process never held the secret, which the
    /// toolkit of the old one freed without wiping. Refused to any other client.
    ReplaceWindow,
}

/// Whether a request concerns one vault: [`Request::scope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestScope {
    /// One vault: the one the request's line names, or without a name the default one.
    /// [`Request::VaultLock`] without a name locks every vault.
    Vault,
    /// The agent: its keys, configuration, log or window, or no vault that is open yet, as
    /// for a new database and a generated password.
    Agent,
}

/// Makes [`Request::name`], [`Request::scope`] and the list of known names of one table,
/// which the compiler holds to every variant.
macro_rules! requests {
    ($($variant:ident => $name:literal, $scope:ident;)+) => {
        impl Request {
            /// The name of the request on the wire.
            #[must_use]
            pub const fn name(&self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => $name,)+
                }
            }

            /// Whether the request concerns one vault.
            #[must_use]
            pub const fn scope(&self) -> RequestScope {
                match self {
                    $(Self::$variant { .. } => RequestScope::$scope,)+
                }
            }
        }

        /// Every request name, for the error that answers an unknown one.
        const KNOWN_REQUESTS: &[&str] = &[$($name),+];
    };
}

requests! {
    Status => "status", Agent;
    SshKeys => "ssh-keys", Agent;
    SshLock => "ssh-lock", Agent;
    SshUnlock => "ssh-unlock", Agent;
    SshSetPolicy => "ssh-set-policy", Agent;
    SshTpmCreate => "ssh-tpm-create", Agent;
    SshTpmDelete => "ssh-tpm-delete", Agent;
    SshEnclaveCreate => "ssh-enclave-create", Agent;
    SshAdd => "ssh-add", Agent;
    Reload => "reload", Agent;
    Settings => "settings", Agent;
    SettingsSet => "settings-set", Agent;
    AuditTail => "audit-tail", Agent;
    AuditVerify => "audit-verify", Agent;
    VaultStatus => "vault-status", Vault;
    VaultUnlock => "vault-unlock", Vault;
    VaultLock => "vault-lock", Vault;
    VaultLogin => "vault-login", Vault;
    VaultLoginApiKey => "vault-login-api-key", Vault;
    VaultLoginSso => "vault-login-sso", Vault;
    VaultLogout => "vault-logout", Vault;
    VaultSync => "vault-sync", Vault;
    VaultQuickUnlockStatus => "vault-quick-unlock-status", Vault;
    VaultQuickUnlockEnable => "vault-quick-unlock-enable", Vault;
    VaultQuickUnlockDisable => "vault-quick-unlock-disable", Vault;
    VaultItems => "vault-items", Vault;
    VaultSearch => "vault-search", Vault;
    VaultGet => "vault-get", Vault;
    VaultRun => "vault-run", Vault;
    VaultCredential => "vault-credential", Vault;
    VaultCreateLogin => "vault-create-login", Vault;
    VaultEditLogin => "vault-edit-login", Vault;
    VaultTrash => "vault-trash", Vault;
    VaultCreateSshKey => "vault-create-ssh-key", Vault;
    VaultEditSshKey => "vault-edit-ssh-key", Vault;
    VaultCreateNote => "vault-create-note", Vault;
    VaultEditNote => "vault-edit-note", Vault;
    VaultCreateCard => "vault-create-card", Vault;
    VaultEditCard => "vault-edit-card", Vault;
    VaultCreateIdentity => "vault-create-identity", Vault;
    VaultEditIdentity => "vault-edit-identity", Vault;
    VaultRestore => "vault-restore", Vault;
    VaultTrashed => "vault-trashed", Vault;
    VaultGeneratePassword => "vault-generate-password", Agent;
    VaultKeepassCreate => "vault-keepass-create", Agent;
    VaultSetup => "vault-setup", Agent;
    VaultKeepassChangeKey => "vault-keepass-change-key", Vault;
    VaultImport => "vault-import", Vault;
    VaultExport => "vault-export", Vault;
    VaultMove => "vault-move", Vault;
    VaultMergePreview => "vault-merge-preview", Vault;
    VaultFolders => "vault-folders", Vault;
    VaultFolderCreate => "vault-folder-create", Vault;
    VaultFolderRename => "vault-folder-rename", Vault;
    VaultFolderMove => "vault-folder-move", Vault;
    VaultFolderRemove => "vault-folder-remove", Vault;
    VaultFolderRestore => "vault-folder-restore", Vault;
    VaultApproveSource => "vault-approve-source", Vault;
    VaultTrashEmpty => "vault-trash-empty", Vault;
    VaultHistory => "vault-history", Vault;
    VaultHistoryPassword => "vault-history-password", Vault;
    VaultAttachmentGet => "vault-attachment-get", Vault;
    VaultHistoryRestore => "vault-history-restore", Vault;
    VaultHistoryRemove => "vault-history-remove", Vault;
    VaultKeepassSettings => "vault-keepass-settings", Vault;
    VaultKeepassSettingsSet => "vault-keepass-settings-set", Vault;
    VaultDelete => "vault-delete", Vault;
    VaultCollections => "vault-collections", Vault;
    VaultCreateInCollections => "vault-create-in-collections", Vault;
    BrowserChallenge => "browser-challenge", Agent;
    BrowserPair => "browser-pair", Vault;
    BrowserLogins => "browser-logins", Vault;
    BrowserFill => "browser-fill", Vault;
    BrowserProfiles => "browser-profiles", Vault;
    BrowserRevoke => "browser-revoke", Vault;
    Stop => "stop", Agent;
    Watch => "watch", Agent;
    OpenWindow => "open-window", Agent;
    ReplaceWindow => "replace-window", Agent;
}

impl Request {
    /// How long a client waits for the answer before it takes the daemon for hung. See
    /// [`AnswerWait`].
    #[must_use]
    pub const fn answer_wait(&self) -> AnswerWait {
        match self {
            // Answered from what the daemon holds. Starting the window is a process
            // started, not a question.
            Self::Status
            | Self::SshKeys
            | Self::SshLock { .. }
            | Self::AuditTail { .. }
            | Self::AuditVerify
            | Self::VaultStatus
            | Self::Settings
            | Self::VaultLock
            | Self::VaultLogout
            | Self::VaultQuickUnlockStatus
            | Self::VaultQuickUnlockDisable
            | Self::VaultItems { prompt: false, .. }
            | Self::VaultTrashed { prompt: false, .. }
            | Self::VaultSearch { prompt: false, .. }
            | Self::VaultFolders { prompt: false }
            | Self::VaultCollections { prompt: false }
            | Self::VaultHistory { prompt: false, .. }
            | Self::VaultHistoryPassword { prompt: false, .. }
            | Self::VaultAttachmentGet { prompt: false, .. }
            | Self::VaultKeepassSettings { prompt: false }
            | Self::VaultGet { prompt: false, .. }
            | Self::VaultGeneratePassword { .. }
            // Two items read and compared; no dialog, no write.
            | Self::VaultMergePreview { .. }
            | Self::BrowserChallenge
            | Self::BrowserLogins { .. }
            | Self::BrowserProfiles
            | Self::Stop
            | Self::Watch
            | Self::OpenWindow
            | Self::ReplaceWindow => AnswerWait::Within(QUICK_ANSWER_WAIT),
            Self::VaultSync => AnswerWait::Within(SERVER_ANSWER_WAIT),
            // A preview that may not ask for the file's password opens no dialog.
            Self::VaultImport { dry_run: true, prompt: false, .. } => {
                AnswerWait::Within(QUICK_ANSWER_WAIT)
            }
            // A dialog or a terminal prompt, maybe behind other dialogs: as long as the
            // person takes. The daemon bounds each question by `prompt_timeout`.
            Self::SshUnlock { .. }
            | Self::SshSetPolicy { .. }
            | Self::SshTpmCreate { .. }
            | Self::SshTpmDelete { .. }
            | Self::SshEnclaveCreate { .. }
            | Self::SshAdd { .. }
            | Self::Reload
            | Self::SettingsSet { .. }
            | Self::VaultUnlock
            | Self::VaultQuickUnlockEnable
            | Self::VaultLogin { .. }
            | Self::VaultLoginApiKey { .. }
            | Self::VaultLoginSso { .. }
            | Self::VaultItems { prompt: true, .. }
            | Self::VaultTrashed { prompt: true, .. }
            | Self::VaultSearch { prompt: true, .. }
            | Self::VaultFolders { prompt: true }
            | Self::VaultCollections { prompt: true }
            | Self::VaultHistory { prompt: true, .. }
            | Self::VaultHistoryPassword { prompt: true, .. }
            | Self::VaultAttachmentGet { prompt: true, .. }
            | Self::VaultKeepassSettings { prompt: true }
            | Self::VaultGet { prompt: true, .. }
            | Self::VaultRun { .. }
            | Self::VaultCredential { .. }
            | Self::BrowserPair { .. }
            | Self::BrowserFill { .. }
            | Self::BrowserRevoke { .. }
            // A dialog, then a write and a sync that each wait on the server.
            | Self::VaultCreateLogin { .. }
            | Self::VaultCreateInCollections { .. }
            | Self::VaultEditLogin { .. }
            | Self::VaultTrash { .. }
            | Self::VaultCreateSshKey { .. }
            | Self::VaultEditSshKey { .. }
            | Self::VaultCreateNote { .. }
            | Self::VaultEditNote { .. }
            | Self::VaultCreateCard { .. }
            | Self::VaultEditCard { .. }
            | Self::VaultCreateIdentity { .. }
            | Self::VaultEditIdentity { .. }
            | Self::VaultRestore { .. }
            | Self::VaultDelete { .. }
            | Self::VaultMove { .. }
            | Self::VaultImport { .. }
            | Self::VaultExport { .. }
            | Self::VaultFolderCreate { .. }
            | Self::VaultFolderRename { .. }
            | Self::VaultFolderMove { .. }
            | Self::VaultFolderRemove { .. }
            | Self::VaultFolderRestore { .. }
            // A password typed at a terminal, then a key derivation.
            | Self::VaultApproveSource
            | Self::VaultTrashEmpty
            | Self::VaultHistoryRestore { .. }
            | Self::VaultHistoryRemove { .. }
            // A dialog, then a key derivation and a write to disk.
            | Self::VaultKeepassCreate { .. }
            // A dialog, then the file and the vault opened.
            | Self::VaultSetup { .. }
            | Self::VaultKeepassChangeKey { .. }
            | Self::VaultKeepassSettingsSet { .. } => AnswerWait::OnPerson,
        }
    }
}

/// How long a client waits for the answer to a request: [`Request::answer_wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerWait {
    /// The daemon answers within this time unless it hangs.
    Within(Duration),
    /// The answer may wait on a person, in a dialog or a terminal prompt, and has no bound
    /// a client could know: the daemon bounds each question by its `prompt_timeout`, but
    /// a request may ask several and wait behind other dialogs.
    OnPerson,
}

/// How long a request the daemon answers from what it holds may take.
pub const QUICK_ANSWER_WAIT: Duration = Duration::from_secs(10);

/// The [`ControlError::reason`] of a [`Request::SettingsSet`] refused before any dialog: it
/// would approve a vault source no configuration you approved names, and the only proof
/// the agent could ask for is a click. Unlocking or logging in to the vault first, or a
/// `reload`, approves the source with a stronger proof.
pub const SOURCES_UNAPPROVED_REASON: &str = "sources-unapproved";

/// The start of the [`ControlError::reason`] of a password login refused because the
/// account has to use single sign-on. See [`sso_required_reason`].
const SSO_REQUIRED_REASON: &str = "sso-required";

/// The reason of such a refusal. `argument` is what `vault login --sso` needs after it on
/// this server, if anything.
#[must_use]
pub fn sso_required_reason(argument: Option<&str>) -> String {
    match argument {
        Some(argument) => format!("{SSO_REQUIRED_REASON} {argument}"),
        None => SSO_REQUIRED_REASON.to_owned(),
    }
}

/// The command to run after a refusal with `reason`, when it is one of
/// [`sso_required_reason`].
#[must_use]
pub fn sso_login_command(reason: Option<&str>) -> Option<String> {
    let rest = reason?.strip_prefix(SSO_REQUIRED_REASON)?;
    (rest.is_empty() || rest.starts_with(' ')).then(|| format!("chaveiro vault login --sso{rest}"))
}

/// How long [`Request::VaultSync`] may take. It waits for a sync in progress, then runs
/// its own; each renews the session in up to two exchanges with the server and downloads
/// the vault in a third, and the daemon gives up on an exchange after 195 seconds (15 to
/// connect, 180 for the rest). Two syncs of three exchanges come to 19.5 minutes.
pub const SERVER_ANSWER_WAIT: Duration = Duration::from_secs(20 * 60);

/// What the daemon answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum Response {
    /// Answer to [`Request::Status`]. Boxed: it is several times the size of the others.
    Status(Box<DaemonStatus>),
    /// Answer to [`Request::SshKeys`].
    SshKeys {
        /// The keys, in the order `ssh` is offered them.
        keys: Vec<SshKey>,
    },
    /// Answer to [`Request::SshLock`].
    SshLocked {
        /// How many keys were unlocked and are now locked.
        locked: u32,
    },
    /// Answer to [`Request::SshUnlock`]: the key is unlocked.
    SshUnlocked {
        /// The configured name of the key.
        key: String,
        /// The key was unlocked already, and nothing was asked.
        #[serde(default, skip_serializing_if = "is_false")]
        already: bool,
        /// Seconds until the key locks itself. Absent when it stays unlocked until a
        /// session event; zero when the dialog chose to keep it for no time.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_seconds: Option<u64>,
    },
    /// Answer to [`Request::SshSetPolicy`]: the file is written and the agent reloaded it.
    SshPolicySet {
        /// The key as the agent serves it now, under its new policy. A vault key that had
        /// no entry may be served under the name of the entry the edit created.
        key: Box<SshKey>,
        /// What changed, one line per setting: `gate confirm → none`.
        changes: Vec<String>,
    },
    /// Answer to [`Request::SshTpmCreate`]: the key is made, the entry written, and the
    /// agent serves the key.
    SshTpmCreated {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// The key wants a PIN for each signature.
        #[serde(default, skip_serializing_if = "is_false")]
        pin: bool,
    },
    /// Answer to [`Request::SshTpmDelete`]: the key is gone from the TPM and the entry from
    /// the file, unless `kept_key_name` says the TPM's key was left alone.
    SshTpmDeleted {
        /// The name the key was served under.
        name: String,
        /// The key's SHA256 fingerprint, for a server's authorized keys.
        fingerprint: String,
        /// The TPM held a key under this name that is not the one the entry listed, so only
        /// the entry was removed and this key, named as the TPM names it, stays.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        kept_key_name: Option<String>,
    },
    /// Answer to [`Request::SshEnclaveCreate`]: the key is made, the entry written, and the
    /// agent serves the key.
    SshEnclaveCreated {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// What each signature asks of the person.
        access: SshEnclaveAccess,
    },
    /// Answer to [`Request::SshTpmDelete`] for a Secure Enclave key: the entry is gone from the
    /// file. The wrapped key is not deleted from the chip (it was never stored there, only
    /// wrapped by it), so a copy of the entry's text still gives the key back on this Mac.
    SshEnclaveDeleted {
        /// The name the key was served under.
        name: String,
        /// The key's SHA256 fingerprint, for a server's authorized keys.
        fingerprint: String,
    },
    /// Answer to [`Request::SshAdd`]: the entry is written and the agent serves the key.
    SshKeyAdded {
        /// The key as the agent serves it now.
        key: Box<SshKey>,
        /// The configuration file the entry was written to.
        config_file: String,
    },
    /// Answer to [`Request::SshTpmDelete`] for a key read from a file: the entry is gone
    /// from the configuration and the file stays.
    SshEntryRemoved {
        /// The name the key was served under.
        name: String,
        /// The key file the entry named, which is not touched.
        path: String,
    },
    /// Answer to [`Request::Settings`].
    Settings(Box<ConfigSettings>),
    /// Answer to [`Request::SettingsSet`]: the file is written and the agent loaded it, or
    /// nothing differed.
    SettingsSet {
        /// The settings as the agent holds them now.
        settings: Box<ConfigSettings>,
        /// What changed, one line per setting: `vault.lock_after 15m → 5m`. Empty when the
        /// request asked for what was there already, and nothing was written.
        changes: Vec<String>,
    },
    /// Answer to [`Request::Reload`].
    Reloaded {
        /// How many keys are served now.
        keys: u32,
        /// Keys of the configuration that are not served, and why.
        problems: Vec<Problem>,
    },
    /// Answer to [`Request::AuditTail`].
    AuditTail {
        /// The records, oldest first.
        records: Vec<AuditRecord>,
    },
    /// Answer to [`Request::AuditVerify`].
    AuditChain {
        /// Every place where the chain breaks, oldest first. Empty when it holds.
        breaks: Vec<AuditChainBreak>,
    },
    /// Answer to the vault requests that change or show its state: the vault as the
    /// request left it.
    Vault(VaultStatus),
    /// Answer to [`Request::VaultItems`].
    VaultItems {
        /// The items, by name.
        items: Vec<VaultItem>,
    },
    /// Answer to [`Request::VaultGet`].
    VaultField(VaultFieldValue),
    /// Answer to [`Request::VaultCredential`] and [`Request::BrowserFill`].
    VaultCredential(VaultCredential),
    /// Answer to [`Request::BrowserChallenge`].
    BrowserChallenge {
        /// 32 random bytes, in Base64.
        challenge: String,
    },
    /// Answer to [`Request::BrowserPair`].
    BrowserPaired(BrowserProfile),
    /// Answer to [`Request::BrowserLogins`].
    BrowserLogins {
        /// The logins, by name.
        logins: Vec<BrowserLogin>,
    },
    /// Answer to [`Request::BrowserProfiles`].
    BrowserProfiles {
        /// The profiles, by name.
        profiles: Vec<BrowserProfile>,
        /// Whether the list was checked against the vault's key. False while the vault is
        /// locked: the list then is what the file says.
        verified: bool,
    },
    /// Answer to [`Request::BrowserRevoke`].
    BrowserRevoked(BrowserProfile),
    /// Answer to [`Request::VaultRun`].
    VaultRun {
        /// The values, in the order they were asked for.
        fields: Vec<VaultFieldValue>,
    },
    /// Answer to [`Request::VaultCreateLogin`], [`Request::VaultEditLogin`] and
    /// [`Request::VaultTrash`]: the server took the write.
    VaultWritten(VaultWritten),
    /// Answer to [`Request::VaultCreateSshKey`]: the server took the item.
    VaultSshKeyCreated(VaultSshKeyCreated),
    /// Answer to [`Request::VaultImport`].
    VaultImport(VaultImportReport),
    /// Answer to [`Request::VaultExport`]: the file is written.
    VaultExport(VaultExportReport),
    /// Answer to [`Request::VaultMove`]: the item is in the other vault, and the original
    /// left its own.
    VaultMoved(VaultMoved),
    /// Answer to [`Request::VaultMergePreview`].
    VaultMergePreview(VaultMergePreview),
    /// Answer to [`Request::VaultCollections`].
    VaultCollections {
        /// The collections this member may add items to.
        collections: Vec<VaultCollection>,
    },
    /// Answer to [`Request::VaultFolders`].
    VaultFolders {
        /// The folders: the ones outside the recycle bin in document order, parents before
        /// their subfolders, then the ones in it. The root group and the recycle bin
        /// themselves are not listed.
        folders: Vec<VaultFolder>,
    },
    /// Answer to [`Request::VaultFolderRename`], [`Request::VaultFolderMove`],
    /// [`Request::VaultFolderRemove`] and [`Request::VaultFolderRestore`]: the file holds the
    /// change.
    VaultFolderWritten(VaultFolderWritten),
    /// Answer to [`Request::VaultTrashEmpty`]: the recycle bin is empty in the file.
    VaultTrashEmptied(VaultTrashEmptied),
    /// Answer to [`Request::VaultHistory`].
    VaultHistory(VaultHistory),
    /// Answer to [`Request::VaultHistoryRestore`] and [`Request::VaultHistoryRemove`]: the
    /// file holds the change.
    VaultHistoryWritten(VaultHistoryWritten),
    /// Answer to [`Request::VaultQuickUnlockStatus`], [`Request::VaultQuickUnlockEnable`]
    /// and [`Request::VaultQuickUnlockDisable`].
    VaultQuickUnlock(VaultQuickUnlock),
    /// Answer to [`Request::VaultGeneratePassword`].
    GeneratedPassword {
        /// The password.
        password: SecretText,
    },
    /// Answer to [`Request::VaultKeepassCreate`]: the database is on disk.
    KeepassCreated(KeepassCreated),
    /// Answer to [`Request::VaultSetup`]: the file holds the vault and the daemon opened it.
    VaultSetUp {
        /// The configuration file written.
        config_file: String,
    },
    /// Answer to [`Request::VaultKeepassSettings`].
    VaultKeepassSettings(KeepassSettings),
    /// Answer to [`Request::VaultKeepassSettingsSet`]: the file holds the change.
    VaultKeepassSettingsChanged(KeepassSettingsChanged),
    /// Answer to [`Request::VaultKeepassChangeKey`]: the database is saved under the new
    /// key, and the vault holds it.
    KeepassKeyChanged(KeepassKeyChanged),
    /// Answer to [`Request::VaultApproveSource`]: the sources are trusted from now on.
    VaultSourceApproved(VaultSourceApproved),
    /// Answer to [`Request::Stop`]. The daemon ends after sending it.
    Stopping,
    /// Answer to [`Request::Watch`]: [`Event`] lines follow.
    Watching {
        /// The client is the daemon's own window: the process the daemon started for
        /// [`Request::OpenWindow`], as the kernel names it. It gets [`Event::Raise`].
        #[serde(default, skip_serializing_if = "is_false")]
        window: bool,
    },
    /// Answer to [`Request::OpenWindow`].
    WindowOpened {
        /// The window was open already, and was asked to come to the front.
        #[serde(default, skip_serializing_if = "is_false")]
        already: bool,
    },
    /// Answer to [`Request::ReplaceWindow`]: the new window runs, and the daemon no longer
    /// takes the sender for its window.
    WindowReplaced,
    /// The request was not carried out.
    Error(ControlError),
}

/// Something a client shows changed. Sent on a connection that asked for
/// [`Request::Watch`]. An event says what to read again, not what it now holds: the
/// client asks for that.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum Event {
    /// The vault changed: read [`Request::VaultStatus`] again, and the items after an
    /// unlock or a replacement.
    Vault {
        /// What happened to it.
        change: VaultChange,
        /// The name of the vault that changed, as [`VaultRow::name`] gives it. Absent from a
        /// daemon older than the field: then any of its vaults may have changed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault: Option<String>,
    },
    /// An SSH key was unlocked, locked or ran out, or the key set changed: read
    /// [`Request::SshKeys`] again.
    SshKeys,
    /// The daemon read its configuration again: read [`Request::Status`] and
    /// [`Request::VaultStatus`] again, which carry settings.
    Reloaded,
    /// The daemon is ending. It may end before this line is out: the end of the
    /// connection says the same.
    Stopping,
    /// [`Request::OpenWindow`] found the window open: come to the front. Sent to the
    /// daemon's own window only.
    Raise,
    /// The audit log grew: read [`Request::AuditTail`] again. The event carries no record,
    /// and says nothing of how many were written since the last one: a burst of records
    /// may come as one event or as several.
    Audit,
    /// An event from a newer daemon. Reading everything again is always correct.
    #[serde(other)]
    Other,
}

/// What happened to the vault, in an [`Event::Vault`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultChange {
    /// The master password unlocked it.
    Unlocked,
    /// It was locked.
    Locked,
    /// What the device holds was replaced or removed: a login, a logout, a sync.
    Replaced,
    /// A sync brought nothing; [`VaultStatus::sync_problem`] says why.
    SyncFailed,
    /// A change from a newer daemon.
    #[serde(other)]
    Other,
}

/// Why a request was not carried out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlError {
    /// The kind of failure, for programs.
    pub code: ErrorCode,
    /// The failure in words, for people. It names the invalid value and what was expected.
    pub message: String,
    /// Why, for programs, as the audit log records it, when the refusal has a record:
    /// for [`ErrorCode::NotApproved`] one of `user-denied`, `timeout`,
    /// `too-many-attempts`, `cancelled`, `no-prompter` and `not-asked`; for a field
    /// `vault-get` did not read, `unknown-item`, `unknown-field`, `field-absent` and the
    /// like; for a [`Request::SettingsSet`] refused before its dialog,
    /// [`SOURCES_UNAPPROVED_REASON`]. A client keeps working with a reason it does not
    /// know, and without one: a daemon older than this field sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ControlError {
    /// An error of kind `code`, without a reason.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), reason: None }
    }

    /// The same error, with `reason` for programs. See [`ControlError::reason`].
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlError {}

/// The kinds of failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The request carries a protocol version the daemon does not speak.
    UnsupportedVersion,
    /// The daemon does not know the request.
    UnknownRequest,
    /// The request is not a JSON object of the expected shape.
    Malformed,
    /// No SSH key has the given name.
    UnknownKey,
    /// The configuration has problems; the daemon keeps the one it had.
    InvalidConfiguration,
    /// The daemon has no vault: the configuration names none, or it could not be opened.
    NoVault,
    /// The vault's account is not logged in on this device.
    VaultLoggedOut,
    /// The request needs an unlocked vault, and the vault is locked.
    VaultLocked,
    /// The user did not approve: the dialog was denied, timed out or could not be shown,
    /// or the secret was wrong too often.
    NotApproved,
    /// The kind or the policy of the key rules out what the request asks: a vault key
    /// or one without a passphrase to unlock, one kept for no time, a `gui-only` one
    /// with only a terminal to ask in.
    NotAllowed,
    /// A login met key derivation settings it refuses unless told to accept the change.
    KdfChanged,
    /// A key file sent to import does not decrypt with the passphrase given, or needs one
    /// and came without. No dialog was shown; the client may ask for it again.
    WrongPassphrase,
    /// The daemon tried and failed.
    Failed,
    /// A code from a newer daemon.
    #[serde(other)]
    Other,
}

/// The [`DaemonStatus::sealing`] of a daemon that seals secrets under a key in its own
/// memory: they are pinned, not sealed out of its reach.
pub use chaveiro_core::seal::IN_PROCESS_BACKEND as SEALING_IN_PROCESS;

/// Answer to [`Request::Status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    /// The daemon's version.
    pub version: String,
    /// Its process id.
    pub pid: u32,
    /// When it started, RFC 3339 in UTC.
    pub started: String,
    /// Seconds since it started.
    pub uptime_seconds: u64,
    /// The configuration file it reads.
    pub config_file: String,
    /// Where `ssh` reaches it: a socket path or a pipe name.
    pub agent_endpoint: String,
    /// The same endpoint in the form `IdentityAgent` takes.
    pub identity_agent: String,
    /// The endpoint for clients inside WSL. Windows only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_endpoint: Option<String>,
    /// The WSL listeners that connected since the daemon started, one per distribution, with
    /// the version each one reported and how it stands to the daemon's own. Empty when none
    /// connected yet, and from a daemon older than the field. Not
    /// [`problems`](Self::problems): a listener a release apart works.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wsl_listeners: Vec<WslListener>,
    /// The signing sessions in force, empty when none and from a daemon older than the
    /// field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_sessions: Vec<SignSessionStatus>,
    /// The program that asks the user.
    pub prompter: String,
    /// Whether that program can be started and has a session to show a dialog in.
    pub prompter_available: bool,
    /// How many SSH keys are served.
    pub keys: u32,
    /// How many of them are unlocked.
    pub unlocked_keys: u32,
    /// The measures that protect the daemon's own process, by name: `not_dumpable`,
    /// `process_access_restricted` and so on. Empty when none is in effect.
    #[serde(default)]
    pub hardening: Vec<String>,
    /// What keeps the key that seals the secrets of an unlocked vault and of retained SSH
    /// keys: a backend of the system (`CryptProtectMemory`), or [`SEALING_IN_PROCESS`] when
    /// that key sits in the daemon's own memory and the secrets are only pinned. Absent from
    /// a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing: Option<String>,
    /// Whether the user's own programs can read the dialog and the window programs the
    /// daemon starts: `Some(true)` when any of them can, `Some(false)` when none can. On
    /// Linux a program the user cannot read starts non-dumpable from its exec, which one
    /// the user can read does only once it has hardened itself. `None` where the daemon
    /// does not measure it (systems other than Linux), or from an older daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helpers_readable: Option<bool>,
    /// Whether the daemon's own program was replaced on disk after it started: an update
    /// was installed, and it takes effect when the daemon restarts. Not a problem, and not
    /// in [`problems`](Self::problems). Absent when false, and from a daemon older than the
    /// field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_installed: bool,
    /// The version of a release newer than the daemon's that the last check of the update
    /// feed found and verified, when `[update] check` is on. Not a problem: the user fetches
    /// it with `chaveiro update stage`. Absent when there is none, and from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_available: Option<String>,
    /// `[update] install` as the daemon has it in effect, `"ask"` or `"when-locked"`: the
    /// setting held to what the user approved, not what `config.toml` says now. `chaveiro
    /// update apply` reads it here, because a program that can write the file could
    /// otherwise turn the question off. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_install: Option<String>,
    /// `window.shortcut` as the daemon has it in effect: the system-wide shortcut its
    /// window takes. `None` when off, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_shortcut: Option<String>,
    /// `window.auto_type` as the daemon has it in effect: its window may offer to type a
    /// login into the program that was in front. False when off, and from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub window_auto_type: bool,
    /// The default vault, else the first the configuration names, when the daemon has
    /// one. Kept beside [`vaults`](Self::vaults) for the clients that read only this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<VaultStatus>,
    /// Every vault the daemon opened, in the order of the configuration. Empty without a
    /// vault, and from a daemon older than the field, which has only
    /// [`vault`](Self::vault).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vaults: Vec<VaultRow>,
    /// Where the vault's tokens, API key and quick unlock key are kept, in words: Credential
    /// Manager, the Keychain, the Secret Service collection, or the files under the state
    /// directory with the reason the Secret Service was not used. Absent when the daemon
    /// has no vault, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_store: Option<String>,
    /// Whether the configuration in force was checked against the baseline of what the user
    /// approved. Absent from a daemon older than the field, which keeps no baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configuration: Option<ConfigurationStatus>,
    /// The machine settings the daemon's protections depend on: disk and swap encryption,
    /// hibernation, Yama, System Integrity Protection, a credential store kept in files,
    /// whether a suspend waits for the lock.
    /// Notes, not problems: the daemon runs the same either way. Empty from a daemon older
    /// than the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machine: Vec<MachineNote>,
    /// What does not work: keys of the configuration that are not served, hardening
    /// measures that did not apply, secrets that could not be kept out of swap.
    pub problems: Vec<Problem>,
    /// What the daemon supports, as [`capabilities`] lists it: the name of every request it
    /// answers, and of each [`capability`] it has. `None` from a daemon older than the
    /// field, which says nothing: a client then tries a request and reads
    /// [`ErrorCode::UnknownRequest`] as "not supported".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<Vec<String>>,
}

/// One WSL listener of [`DaemonStatus::wsl_listeners`], as its last connection described it.
/// The daemon takes the words from a hello, which is a claim: they are for a person to read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslListener {
    /// The distribution it runs in; absent when it did not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distribution: Option<String>,
    /// The version of `chaveiro-wsl` it reported; absent from a listener older than the
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// How that version stands to the daemon's.
    pub compatibility: WslCompatibility,
}

/// How a [`WslListener`]'s version stands to the daemon's: the same release rule decides
/// all of these (see `docs/wsl.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum WslCompatibility {
    /// The same version.
    Same,
    /// Different, within one release: it works.
    Compatible,
    /// Two or more releases apart, or another major: the daemon refuses its connections.
    Refused,
    /// It reported no version that can be read; the daemon serves it.
    Unknown,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// One vault of [`DaemonStatus::vaults`]: its status with its name and how it locks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRow {
    /// The vault's name in the configuration: `default` for a `[vault]` table, `<name>`
    /// for `[vaults.<name>]`. The name a request's `vault` takes.
    pub name: String,
    /// The vault, as [`Request::VaultStatus`] for that name answers.
    #[serde(flatten)]
    pub status: VaultStatus,
    /// `lock_after` of the vault's table as the configuration writes it: `15m`, or
    /// `never`.
    pub lock_after: String,
    /// The session events that lock the vault, as the configuration writes them
    /// (`screen-lock`, `suspend`, `logout`): those of its table and of the keys it
    /// serves.
    pub relock_on: Vec<String>,
    /// Whether quick unlock is turned on. Absent where the source has none, or its record
    /// could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<bool>,
}

/// One machine setting a protection of the daemon depends on, as [`DaemonStatus::machine`]
/// lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineNote {
    /// Which setting: `disk-encryption`, `swap-encryption`, `hibernation`,
    /// `ptrace-restriction`, `kernel-lockdown`, `integrity-protection`, `credential-store`
    /// or `suspend-wait`.
    pub setting: String,
    /// `on`, `off` or `unknown`: whether the setting is on, or could not be read.
    pub state: String,
    /// Whether this state leaves the protection that depends on the setting without it.
    pub exposes: bool,
    /// What was read, or why nothing could be.
    pub detail: String,
    /// The reason behind [`detail`](Self::detail), for a client that words it in its own
    /// language. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// Where the configuration in force stands against the baseline of what the user last
/// approved. A restart loads the file, and only the baseline tells a file the user approved
/// from one a program of theirs wrote while the daemon was down.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigurationStatus {
    /// True when the baseline was authenticated at an unlock since the daemon started, and
    /// the configuration in force is what it allows or what the user approved on top of it.
    pub verified: bool,
    /// Why, in words: what the daemon is waiting for, what it serves meanwhile, or what
    /// was wrong with the baseline.
    pub detail: String,
    /// The reason behind [`detail`](Self::detail), for a client that words it in its own
    /// language. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// The settings outside the keys, as [`Request::Settings`] reports them. Durations are
/// written as the configuration writes them: `15m`, `1h30m`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSettings {
    /// The configuration file the settings are written to.
    pub config_file: String,
    /// `[agent]`.
    pub agent: SettingsAgent,
    /// `[window]`.
    pub window: SettingsWindow,
    /// `[update]`. A daemon older than the page's Updates controls says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<SettingsUpdate>,
    /// Each vault, in the order of the file.
    pub vaults: Vec<SettingsVault>,
}

/// The settings of `[agent]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsAgent {
    /// `prompt_timeout`.
    pub prompt_timeout: String,
    /// `burst`.
    pub burst: String,
    /// `language`, by its tag; `None` follows the system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// `allow_screen_capture`.
    pub allow_screen_capture: bool,
    /// `prompter`, which [`Request::SettingsSet`] does not change; `None` for the bundled
    /// dialog.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompter: Option<String>,
}

/// The settings of `[window]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsWindow {
    /// `tray`.
    pub tray: bool,
    /// `start_in_tray`.
    pub start_in_tray: bool,
    /// `shortcut`; `None` is off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shortcut: Option<String>,
    /// `auto_type`; `None` from a daemon older than the setting, which would refuse a
    /// change of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_type: Option<bool>,
}

/// The settings of `[update]`, as in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsUpdate {
    /// `check`.
    pub check: bool,
    /// `channel`, `stable` or `beta`; `None` when the file does not write it and the agent
    /// follows `default_channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The channel of the installed version, which a file without `channel` follows.
    pub default_channel: String,
    /// `install`.
    pub install: String,
}

/// The settings of one vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsVault {
    /// Its name, as [`VaultRow::name`] gives it.
    pub name: String,
    /// The table that holds its settings, `vault` or `vaults.<name>`: a [`SettingEdit`]
    /// names its settings after it.
    pub table: String,
    /// What kind of source it is.
    pub kind: VaultKind,
    /// The server or the database path, which [`Request::SettingsSet`] does not change.
    pub source: String,
    /// The account email the file names, for an account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// `lock_after`, or `never`.
    pub lock_after: String,
    /// `relock_on`.
    pub relock_on: Vec<String>,
    /// `cli_gate`.
    pub cli_gate: String,
    /// `clipboard_clear`.
    pub clipboard_clear: String,
    /// `sync_interval`.
    pub sync_interval: String,
    /// `quick_unlock_max_age`.
    pub quick_unlock_max_age: String,
    /// `quick_unlock_after_restart`.
    pub quick_unlock_after_restart: bool,
    /// `quick_unlock_login_password`. A daemon older than the setting says nothing, which
    /// reads as off.
    #[serde(default)]
    pub quick_unlock_login_password: bool,
}

/// One setting [`Request::SettingsSet`] changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingEdit {
    /// The setting as the file names it, table first: `agent.burst`, `window.tray`,
    /// `vault.lock_after`, `vaults.work.relock_on`.
    pub setting: String,
    /// The new value. Absent takes the setting out of the file, back to its default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<SettingValue>,
}

/// The value of a [`SettingEdit`]: a flag, a string or a list of strings, as the file writes
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// `true` or `false`.
    Flag(bool),
    /// A duration, a gate or a language.
    Text(String),
    /// The events of `relock_on`.
    List(Vec<String>),
}

/// What a daemon can do besides answering a request, by the name
/// [`DaemonStatus::capabilities`] lists it under. A request is listed by its own name.
pub mod capability {
    /// [`VaultCustomField::kind`](crate::VaultCustomField::kind) is read: a client may ask
    /// for a checkbox.
    pub const FIELD_KIND: &str = "vault-field-kind";
    /// [`SshKeyMaterial::ImportFile`](crate::SshKeyMaterial::ImportFile) is read: the
    /// daemon decrypts a key file a client sends.
    pub const IMPORT_KEY_FILE: &str = "vault-import-key-file";
    /// The `field_order` of an edit ([`VaultLoginChanges::field_order`](crate::VaultLoginChanges::field_order)
    /// and its kin) is read. A daemon older than it ignores the order and saves the rest,
    /// so a client sends one only to a daemon that lists this.
    pub const FIELD_ORDER: &str = "vault-field-order";
    /// The `folder` of a new item ([`VaultLogin::folder`](crate::VaultLogin::folder) and
    /// its kin) and of an edit is read. A daemon older than it ignores the folder and saves
    /// the item where it was, or in no folder, so a client sends one only to a daemon that
    /// lists this.
    pub const FOLDER: &str = "vault-folder";
    /// A KeePass database holds cards and identities: the daemon writes them as entries
    /// and lists such entries as cards and identities. A daemon older than it refuses them
    /// there, so a client offers them on a database only to a daemon that lists this.
    pub const DATABASE_CARDS: &str = "vault-database-cards";
    /// The `vault` beside a request's `version` is read: it names the vault a vault
    /// request is for. A daemon older than it ignores the name and answers for its one
    /// vault, so a client names a vault only to a daemon that lists this.
    pub const VAULT_NAMES: &str = "vault-names";
    /// The `folder` of a new SSH key ([`VaultNewSshKey::folder`](crate::VaultNewSshKey::folder))
    /// is read. A daemon older than it saves the key in no folder, so a client sends one
    /// only to a daemon that lists this.
    pub const NEW_KEY_FOLDER: &str = "vault-new-key-folder";
    /// Every capability, in the order [`capabilities`](crate::capabilities) lists them.
    pub const ALL: [&str; 7] = [
        FIELD_KIND,
        IMPORT_KEY_FILE,
        FIELD_ORDER,
        FOLDER,
        DATABASE_CARDS,
        VAULT_NAMES,
        NEW_KEY_FOLDER,
    ];
}

/// What this version of the daemon supports, for [`DaemonStatus::capabilities`]: every
/// request name, then every [`capability`].
#[must_use]
pub fn capabilities() -> Vec<String> {
    KNOWN_REQUESTS.iter().chain(&capability::ALL).map(|name| (*name).to_owned()).collect()
}

/// The vault as the daemon holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultStatus {
    /// Where the vault comes from: the server's URL, or the path of the database file.
    /// Named `server` since before there was a second kind.
    pub server: String,
    /// What kind of source that is. A daemon older than the field has only the first.
    #[serde(default)]
    pub kind: VaultKind,
    /// What the source can do besides being unlocked and read. A client offers a login,
    /// a sync, an edit or quick unlock only where it says so. From a daemon older than
    /// the field it says all of them, which is what such a daemon's only source does.
    #[serde(default)]
    pub supports: VaultSupport,
    /// Logged out, locked or unlocked.
    pub state: VaultState,
    /// The account, usually an email address. Absent while logged out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// True when the server wants a new login before it syncs again. What is on this
    /// device stays usable.
    #[serde(default)]
    pub login_required: bool,
    /// Why the account is logged out, when the daemon knows more than "nobody logged in".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// How many SSH keys of the vault the daemon serves.
    pub ssh_keys: u32,
    /// Seconds since what the daemon holds came from the vault's source: the login or the
    /// latest sync of an account, the latest reading of a file. Absent while logged out,
    /// and for a file while locked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_seconds_ago: Option<u64>,
    /// Why the latest sync brought nothing, when it did not. What is on this device
    /// stays usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The account `email` of `[vault]` names: what a login that names none uses. Absent
    /// when the configuration names none, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_email: Option<String>,
    /// `cli_gate` of `[vault]` as the configuration writes it: what a secret field read
    /// through [`Request::VaultGet`] requires, `none`, `confirm` or `master`. Absent from a
    /// daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_gate: Option<String>,
    /// `clipboard_clear` of `[vault]`, in seconds: how long a client keeps a copied secret
    /// on the clipboard. Absent from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clipboard_clear_seconds: Option<u64>,
    /// How the account on this device logged in. Absent while logged out, when the
    /// daemon no longer knows, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_method: Option<VaultLoginMethod>,
    /// What the user should know about the account's key derivation. Empty when there is
    /// nothing, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<VaultWarning>,
    /// Why the keyring was not in use when the daemon started, set only while
    /// [`login_required`](Self::login_required) is true and the daemon keeps its tokens in
    /// files for that reason. The session the account needs may then be in the keyring,
    /// out of reach, and the server asked for nothing: a client says so instead of blaming
    /// the server. Absent otherwise, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyring_problem: Option<String>,
    /// A [`Request::VaultTrash`] deletes an item for good in this vault now, so no
    /// `vault-restore` brings it back: a KeePass database with its recycle bin turned off.
    /// A client words the button, the line that waits for the dialog and the question before
    /// it as a delete, as the dialog itself does. Only an unlocked vault knows; it is false
    /// while locked, and from a daemon older than the field, which reads as a move to the
    /// trash.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trash_deletes_for_good: bool,
}

/// The kinds of source a vault comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultKind {
    /// An account on a server that speaks the Bitwarden client API.
    #[default]
    Bitwarden,
    /// A KeePass database file (KDBX).
    Keepass,
    /// A kind from a newer daemon.
    #[serde(other)]
    Other,
}

/// The kind in words that finish "the vault is ...".
impl fmt::Display for VaultKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bitwarden => "an account on a Bitwarden server",
            Self::Keepass => "a KeePass database file",
            Self::Other => "of a kind this version of chaveiro does not know",
        })
    }
}

/// Something only some vault sources can do, and the one wording of its refusal: the
/// daemon answers with it, and a client that refuses first, before asking the user for
/// anything, says the same words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOperation {
    /// `vault-login`, `vault-login-api-key` and `vault-login-sso`.
    LogIn,
    /// `vault-logout`.
    LogOut,
    /// `vault-sync`.
    Sync,
    /// Every request that changes an item.
    Write,
    /// `vault-quick-unlock-enable`.
    TurnQuickUnlockOn,
    /// `vault-keepass-change-key`.
    ChangeKey,
}

impl SourceOperation {
    /// What the operation needs of the vault, and the operation, as the sentence says them.
    const fn words(self) -> (&'static str, &'static str) {
        const ACCOUNT_ON_A_SERVER: &str = "a vault with an account on a server";
        match self {
            Self::LogIn => (ACCOUNT_ON_A_SERVER, "log in"),
            Self::LogOut => (ACCOUNT_ON_A_SERVER, "log out"),
            Self::Sync => ("a vault with a newer copy elsewhere", "sync"),
            Self::Write => ("a vault chaveiro changes", "write to it"),
            Self::TurnQuickUnlockOn => {
                ("a vault that seals its key under a system credential", "turn quick unlock on")
            }
            Self::ChangeKey => ("a KeePass database", "change its master key"),
        }
    }

    /// The [`ControlError::reason`] of the refusal.
    #[must_use]
    pub const fn refusal_reason(self) -> &'static str {
        match self {
            Self::Write => "read-only-vault",
            Self::LogIn | Self::LogOut | Self::Sync | Self::TurnQuickUnlockOn | Self::ChangeKey => {
                "unsupported-by-vault"
            }
        }
    }

    /// The sentence that refuses the operation for the vault at `source`, which is of
    /// `kind`: `(vault <source>): expected <what it needs> to <operation> | received: <kind>`.
    #[must_use]
    pub fn refusal_message(self, source: &str, kind: VaultKind) -> String {
        let (needed, operation) = self.words();
        format!("(vault {source}): expected {needed} to {operation} | received: {kind}")
    }

    /// The refusal itself: [`ErrorCode::NotAllowed`], with the reason and the sentence.
    #[must_use]
    pub fn refusal(self, source: &str, kind: VaultKind) -> ControlError {
        ControlError::new(ErrorCode::NotAllowed, self.refusal_message(source, kind))
            .with_reason(self.refusal_reason())
    }
}

/// What a vault's source can do besides being unlocked and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VaultSupport {
    /// It has an account to log in to and out of.
    pub login: bool,
    /// It brings a newer copy on request: a sync with a server.
    pub sync: bool,
    /// Its items can be created, edited, trashed and restored.
    pub write: bool,
    /// It can be unlocked with quick unlock, where the device offers it.
    pub quick_unlock: bool,
}

/// Everything: what the first kind of source does, and what a daemon older than the field
/// means by saying nothing.
impl Default for VaultSupport {
    fn default() -> Self {
        Self { login: true, sync: true, write: true, quick_unlock: true }
    }
}

/// Quick unlock on this device, for the account the daemon's vault holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultQuickUnlock {
    /// Turned on: the device holds an envelope for the account, usable or not.
    pub enabled: bool,
    /// Why the envelope that is there will not unlock, such as the master password not
    /// typed for longer than `max_age_seconds`. The next unlock takes the master
    /// password and deletes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unusable: Option<String>,
    /// Why quick unlock cannot run on this device now: no Windows Hello, a remote
    /// desktop session, a system other than Windows. `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable: Option<String>,
    /// Seconds until the master password is needed again. Absent while turned off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in_seconds: Option<u64>,
    /// The agent restarted and `quick_unlock_after_restart` is false: the master password
    /// has to unlock once before quick unlock does.
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_password_first: bool,
    /// `quick_unlock_max_age` of `[vault]`, in seconds.
    pub max_age_seconds: u64,
    /// `quick_unlock_login_password` in effect: turning quick unlock on makes a key that
    /// also opens with the Mac's login password. Omitted when off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub login_password: bool,
    /// Whether the key quick unlock holds now opens with the Mac's login password; absent
    /// while turned off and where the key has no such choice (Windows Hello). When it
    /// differs from [`VaultQuickUnlock::login_password`], the key was made under the other
    /// setting and turning quick unlock on again replaces it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_login_password: Option<bool>,
    /// What turning it on gives up, one sentence per line, for a client to show before it
    /// asks.
    pub warning: Vec<String>,
}

/// Something about the vault's account the user should know, though nothing failed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "warning", rename_all = "kebab-case")]
pub enum VaultWarning {
    /// The account derives its key with PBKDF2 and fewer iterations than recommended.
    /// It holds until the iterations are raised in the web vault.
    KdfBelowRecommended {
        /// The account's iteration count.
        iterations: u32,
    },
    /// The server's key derivation settings changed and this device took them. Reported
    /// until the vault is next locked or logged out.
    KdfChanged,
    /// A database file derives its key with settings weaker than recommended. It holds
    /// until they are raised with the client that writes the file.
    KdfWeak {
        /// The settings in words, such as `AES-KDF with 60000 rounds`.
        settings: String,
    },
    /// A database file derives its key with weaker settings than when this device last
    /// opened it. Reported until the vault is next locked.
    KdfWeakened {
        /// The settings this device saw before, in words.
        before: String,
        /// The settings the file has now, in words.
        now: String,
    },
    /// A warning from a newer daemon.
    #[serde(other)]
    Other,
}

/// The warning in plain words, the same in the command line and the window.
impl fmt::Display for VaultWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KdfBelowRecommended { iterations } => write!(
                f,
                "the master password is stretched with PBKDF2 at {iterations} iterations, fewer \
                 than recommended; raise them in the web vault's security settings"
            ),
            Self::KdfChanged => f.write_str(
                "the server's key derivation settings changed, and this device now uses them",
            ),
            Self::KdfWeak { settings } => write!(
                f,
                "the database's key is derived with {settings}, weaker than recommended; raise \
                 it in the database's security settings with your KeePass client"
            ),
            Self::KdfWeakened { before, now } => write!(
                f,
                "the database's key derivation went from {before} to {now}, which is weaker; \
                 if you did not change it, someone else wrote the file"
            ),
            Self::Other => f.write_str("a warning this version of chaveiro does not know"),
        }
    }
}

/// How the vault's account logged in on this device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultLoginMethod {
    /// Email and master password, with a second step when the account has one.
    Password,
    /// A personal API key, kept in the credential store to renew the session.
    ApiKey,
    /// A method from a newer daemon.
    #[serde(other)]
    Other,
}

/// What it takes to read the vault's secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultState {
    /// No account on this device: a login comes first.
    LoggedOut,
    /// Nothing more.
    Unlocked,
    /// The master password. A state this build does not know, from a newer daemon, reads as
    /// this one: the client takes nothing for readable, and the daemon says what is missing.
    #[serde(other)]
    Locked,
}

/// How many characters of an item id a list shows. [`Request::VaultGet`] takes an id
/// that long, or longer, when it begins one item's id only.
pub const SHORT_ITEM_ID_LENGTH: usize = 8;

/// A file attached to an item, without its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultAttachment {
    /// The attachment's id on the server; its name in a KeePass database.
    pub id: String,
    /// The file's name. It comes from the server or the file: never use it as a path.
    pub name: String,
    /// The size in bytes: exact for a KeePass database; for a server, the size it states
    /// of the sealed file, a few bytes more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
}

/// One item of the vault, without its secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultItem {
    /// The item's id.
    pub id: String,
    /// The item's name. Empty when it did not decrypt.
    pub name: String,
    /// What kind of item it is.
    #[serde(rename = "type")]
    pub item_type: VaultItemType,
    /// A second line for lists: a login's user name, a card's brand and last digits, an
    /// identity's name, an SSH key's fingerprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtitle: Option<String>,
    /// A login's URIs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    /// Marked as a favorite.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The name of the folder the item is in. Absent for an item in none, and for one in
    /// a folder whose name did not decrypt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The fields that hold a value, by the names [`Request::VaultGet`] takes them by:
    /// `username`, `uri`, `password`, `totp`, `notes` and so on, then the names of the
    /// custom fields, in order. Only whether a value is there, never the value. `None`
    /// from a daemon older than the field: it says nothing about which fields are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filled_fields: Option<Vec<String>>,
    /// Every custom field of the item, filled or not, in order: its name and its kind,
    /// never its value. `None` from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_fields: Option<Vec<VaultFieldSummary>>,
    /// Why the edit of the item's type ([`Request::VaultEditLogin`], `VaultEditNote`,
    /// `VaultEditCard`, `VaultEditIdentity` or `VaultEditSshKey`) would refuse the item, in
    /// the words of that refusal; for a type no request edits, the login edit's refusal.
    /// `None` when it would not refuse, and from a daemon older than the field, which says
    /// nothing either way. A daemon from before the note, card and identity edits gave the
    /// login edit's refusal for every type, and one from before the SSH key edit gave an SSH
    /// key the login edit's refusal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_refusal: Option<String>,
    /// Why [`Request::VaultTrash`] would refuse the item; `None` as for `edit_refusal`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_refusal: Option<String>,
    /// A card's fields that are not secrets, for a form to start from. `None` for
    /// another kind, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub card: Option<VaultListedCard>,
    /// An identity's fields that are not secrets, as `card` is for a card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<VaultListedIdentity>,
    /// The item asks for the master password again before a secret of it is shown,
    /// copied or changed. Absent when it does not, and from an older daemon.
    #[serde(default, skip_serializing_if = "is_false")]
    pub reprompt: bool,
    /// The organization hides the item's password, hidden fields and password history
    /// from this member, and `vault-get` refuses them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub password_hidden: bool,
    /// The files attached to the item, which [`Request::VaultAttachmentGet`] releases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<VaultAttachment>,
}

/// The fields of a card a listing carries: never the number or the code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListedCard {
    /// The cardholder's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// The brand, as stored: `Visa`, `Mastercard`, `Amex` and so on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// The expiry month, as stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// The expiry year, as stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
}

/// The fields of an identity a listing carries, by the names of
/// [`VaultIdentityFields`]: never the social security, passport or licence numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListedIdentity {
    /// Title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// First name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    /// Middle name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    /// Last name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    /// User name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Company.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// First address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    /// Second address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    /// Third address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    /// City or town.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// State or province.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Postal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl VaultListedIdentity {
    /// Each field by its name in [`VaultIdentityFields::named`], with its value when set.
    #[must_use]
    pub fn named(&self) -> [(&'static str, Option<&str>); 15] {
        [
            ("title", self.title.as_deref()),
            ("first_name", self.first_name.as_deref()),
            ("middle_name", self.middle_name.as_deref()),
            ("last_name", self.last_name.as_deref()),
            ("username", self.username.as_deref()),
            ("company", self.company.as_deref()),
            ("email", self.email.as_deref()),
            ("phone", self.phone.as_deref()),
            ("address1", self.address1.as_deref()),
            ("address2", self.address2.as_deref()),
            ("address3", self.address3.as_deref()),
            ("city", self.city.as_deref()),
            ("state", self.state.as_deref()),
            ("postal_code", self.postal_code.as_deref()),
            ("country", self.country.as_deref()),
        ]
    }
}

/// One custom field of a listed item: what it is called and what kind it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFieldSummary {
    /// The field's name.
    pub name: String,
    /// Its kind.
    pub kind: VaultFieldKind,
}

/// The kinds of custom fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultFieldKind {
    /// Shown text.
    Text,
    /// Text that clients show only on request.
    Hidden,
    /// A checkbox: `true` or `false`.
    Boolean,
    /// Shows another field of the item and holds no value of its own. Listed only: a
    /// write cannot make one or set one.
    Linked,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// The kinds of vault items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultItemType {
    /// A login: user name, password, URIs, TOTP.
    Login,
    /// Notes only.
    SecureNote,
    /// A payment card.
    Card,
    /// A person's details.
    Identity,
    /// An SSH key.
    SshKey,
    /// A bank account.
    BankAccount,
    /// A driver's licence.
    DriversLicense,
    /// A passport.
    Passport,
    /// A kind this version does not know.
    #[serde(other)]
    Other,
}

/// What Git says about the credential it wants, for [`Request::VaultCredential`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCredentialQuery {
    /// `https`, `http`, `smtp` and the like.
    pub protocol: String,
    /// The host, with `:port` when the address named one.
    pub host: String,
    /// The path, when Git is configured to send it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The user name, when the address or the configuration already has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// A login's credential, as [`Request::VaultCredential`] released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCredential {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The login's user name, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password.
    pub password: SecretText,
}

/// The most characters the name of a browser profile has.
pub const MAX_BROWSER_PROFILE_CHARS: usize = 64;

/// The [`ControlError::reason`] of a browser request by a profile that is not paired.
pub const BROWSER_NOT_PAIRED_REASON: &str = "browser-not-paired";

/// What a browser profile signs starts with this and a zero byte. The bytes of the
/// connection's [`Response::BrowserChallenge`] follow.
pub const BROWSER_PROOF_CONTEXT: &str = "chaveiro browser extension v1";

/// Shows that the client holds the key of a browser profile: an ECDSA P-256 key the
/// extension made, whose private half its scripts cannot read out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProof {
    /// The public key, in Base64: the 65 bytes of an uncompressed point, which `WebCrypto`
    /// exports as `raw`.
    pub public_key: String,
    /// The signature over [`BROWSER_PROOF_CONTEXT`], a zero byte and the challenge, with
    /// SHA-256, in Base64: the 64 bytes of `r` and `s`, which `WebCrypto` returns.
    pub signature: String,
}

/// A browser profile paired with a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProfile {
    /// What the user calls it.
    pub name: String,
    /// The `SHA256:` fingerprint of its public key.
    pub fingerprint: String,
    /// When it was paired, in seconds since the Unix epoch.
    pub paired_at: u64,
}

/// A login that belongs to a page: enough to pick one, and never a secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserLogin {
    /// The item's id, for [`Request::BrowserFill`].
    pub id: String,
    /// The item's name.
    pub name: String,
    /// Its user name, if it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// The [`ControlError::reason`] of a [`Request::VaultCredential`] or a
/// [`Request::BrowserFill`] no login matches.
pub const NO_LOGIN_REASON: &str = "no-login";

/// The most fields one [`Request::VaultRun`] may name: more would not be read in a dialog.
pub const MAX_RUN_FIELDS: usize = 32;

/// One field a [`Request::VaultRun`] asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRunField {
    /// The item, named as [`Request::VaultGet`] names one.
    pub item: String,
    /// The field, named as [`Request::VaultGet`] names one.
    pub field: String,
    /// The environment variable the program gets the value in, for the dialog.
    pub variable: String,
}

/// One field of an item, as [`Request::VaultGet`] released it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFieldValue {
    /// The item's name.
    pub item: String,
    /// The item's id.
    pub item_id: String,
    /// The field, as the daemon names it: `password`, `totp`, or a custom field's name.
    pub field: String,
    /// The value. For `totp`, the current code.
    pub value: SecretText,
    /// For `totp`: how many seconds the code stays valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds_remaining: Option<u32>,
}

/// A login item to create, for [`Request::VaultCreateLogin`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultLogin {
    /// The item's name; not empty.
    pub name: String,
    /// The user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    /// The TOTP secret: base32, or an `otpauth://` URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<SecretText>,
    /// The URIs, in order, matched as the account's default says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uris: Vec<String>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder to put the item in, by name; see [`FOLDER_FIELD`]. `None` or empty
    /// puts it in no folder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What the `folder` of a write names. For an account, the name of one of its folders, as
/// [`VaultItem::folder`] gives it: a folder that does not exist is refused. For a KeePass
/// database, a group path below the root group, its parts joined with `/` (`Work/Servers`),
/// as KeePassXC's command line names groups: the first group of each name is taken, and
/// a group that does not exist is created. A group whose name holds a `/` cannot be named.
/// In an edit, an empty folder takes the item out of its folder.
///
/// A client sends a folder only to a daemon that lists [`capability::FOLDER`].
pub const FOLDER_FIELD: &str = "folder";

/// A custom field of an item to write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCustomField {
    /// The field's name.
    pub name: String,
    /// Its value. For a checkbox, `true` or `false`.
    pub value: SecretText,
    /// `Some(true)` for a hidden field, which clients show only on request, `Some(false)`
    /// for shown text. `None` keeps the kind of the field the edit changes (a checkbox
    /// stays one), and makes a new field shown text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// The kind the field takes: `text`, `hidden` or `boolean`, whose value is `true` or
    /// `false`. When set it decides, and `hidden`, if also set, has to agree with it;
    /// `None` leaves the kind to `hidden` as above. A `linked` or unknown kind is refused.
    ///
    /// A daemon older than the field ignores it and goes by `hidden` alone, so a client
    /// sends `hidden` beside it, and asks for `boolean` only from a daemon that lists
    /// [`capability::FIELD_KIND`] in [`DaemonStatus::capabilities`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<VaultFieldKind>,
}

impl VaultCustomField {
    /// A field of `kind` set to `value`, with `hidden` set to agree, as a daemon older
    /// than `kind` reads it.
    #[must_use]
    pub fn of_kind(name: String, value: SecretText, kind: VaultFieldKind) -> Self {
        Self { name, value, hidden: Some(kind == VaultFieldKind::Hidden), kind: Some(kind) }
    }
}

/// What [`Request::VaultEditLogin`] changes. A field left out keeps its value; an empty
/// text clears one, except the name, which a login cannot be without.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultLoginChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A new user name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// A new password. The old one goes to the item's password history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<SecretText>,
    /// A new TOTP secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp: Option<SecretText>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// The URIs that replace all of the item's. A URI the item had keeps how it is
    /// matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uris: Option<Vec<String>>,
    /// Custom fields to set: one the item has by that name takes the value and the kind,
    /// in its place; another is added at the end.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The names of the item's custom fields in the order they take, once the fields set,
    /// added and removed are: every field once, and a name several fields share as many
    /// times as they share it, for them in their order. Linked fields count too. `None`
    /// keeps the order, with new fields at the end.
    ///
    /// A daemon older than the field ignores it, so a client sends it only to a daemon
    /// that lists [`capability::FIELD_ORDER`] in [`DaemonStatus::capabilities`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as [`FOLDER_FIELD`] says; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// The name [`VaultLoginChanges::touched`] and its kin give a new order of the custom
/// fields.
pub const FIELD_ORDER_TOUCHED: &str = "field_order";

impl VaultLoginChanges {
    /// What the changes touch, by the names [`Request::VaultGet`] takes: `name`,
    /// `username`, `password`, `totp`, `notes`, `uri`, `favorite`, [`FOLDER_FIELD`],
    /// [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed. Never a value.
    /// Empty when nothing changes.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("username", self.username.is_some()),
                ("password", self.password.is_some()),
                ("totp", self.totp.is_some()),
                ("notes", self.notes.is_some()),
                ("uri", self.uris.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// A secure note to create, for [`Request::VaultCreateNote`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultNote {
    /// The item's name; not empty.
    pub name: String,
    /// The note's text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditNote`] changes, as [`VaultLoginChanges`] does for a login.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultNoteChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New text; empty clears it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultNoteChanges {
    /// What the changes touch: `name`, `notes`, `favorite`, [`FOLDER_FIELD`],
    /// [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed. Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("notes", self.notes.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// A card to create, for [`Request::VaultCreateCard`]. The month and year are text, as the
/// official clients store them: `3`, `2031`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultCard {
    /// The item's name; not empty.
    pub name: String,
    /// The name on the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// `Visa`, `Mastercard` and so on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// The card number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<SecretText>,
    /// The expiry month, `1` to `12`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// The expiry year, four digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    /// The security code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<SecretText>,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditCard`] changes. A field left out keeps its value; an empty text
/// clears one, except the name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultCardChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// A new name on the card.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cardholder_name: Option<String>,
    /// A new brand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<String>,
    /// A new number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<SecretText>,
    /// A new expiry month.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_month: Option<String>,
    /// A new expiry year.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp_year: Option<String>,
    /// A new security code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<SecretText>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultCardChanges {
    /// What the changes touch, by their names here (`cardholder_name`, `number`, ...),
    /// [`FOLDER_FIELD`], [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed.
    /// Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        touched_names(
            &[
                ("name", self.name.is_some()),
                ("cardholder_name", self.cardholder_name.is_some()),
                ("brand", self.brand.is_some()),
                ("number", self.number.is_some()),
                ("exp_month", self.exp_month.is_some()),
                ("exp_year", self.exp_year.is_some()),
                ("code", self.code.is_some()),
                ("notes", self.notes.is_some()),
                ("favorite", self.favorite.is_some()),
                (FOLDER_FIELD, self.folder.is_some()),
                (FIELD_ORDER_TOUCHED, self.field_order.is_some()),
            ],
            &self.fields,
            &self.remove_fields,
        )
    }
}

/// The fields of an identity, as both [`VaultIdentity`] and [`VaultIdentityChanges`] carry
/// them: in a create, the value; in an edit, the new value, empty to clear.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentityFields {
    /// `Mr`, `Ms`, `Dr` and the like.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// First name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    /// Middle name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub middle_name: Option<String>,
    /// Last name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    /// First address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address1: Option<String>,
    /// Second address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address2: Option<String>,
    /// Third address line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address3: Option<String>,
    /// City or town.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// State or province.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Postal code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Country.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Company.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company: Option<String>,
    /// Email address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Social security number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssn: Option<SecretText>,
    /// User name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// Passport number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passport_number: Option<SecretText>,
    /// Driver's licence number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_number: Option<SecretText>,
}

impl VaultIdentityFields {
    /// Whether no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.named().iter().all(|(_, value)| value.is_none())
    }

    /// Each field by its name here, with its value when set, in the official clients'
    /// order. The secrets are among them: for a caller that encrypts or compares, not one
    /// that shows.
    #[must_use]
    pub fn named(&self) -> [(&'static str, Option<&str>); 18] {
        [
            ("title", self.title.as_deref()),
            ("first_name", self.first_name.as_deref()),
            ("middle_name", self.middle_name.as_deref()),
            ("last_name", self.last_name.as_deref()),
            ("address1", self.address1.as_deref()),
            ("address2", self.address2.as_deref()),
            ("address3", self.address3.as_deref()),
            ("city", self.city.as_deref()),
            ("state", self.state.as_deref()),
            ("postal_code", self.postal_code.as_deref()),
            ("country", self.country.as_deref()),
            ("company", self.company.as_deref()),
            ("email", self.email.as_deref()),
            ("phone", self.phone.as_deref()),
            ("ssn", self.ssn.as_ref().map(SecretText::expose)),
            ("username", self.username.as_deref()),
            ("passport_number", self.passport_number.as_ref().map(SecretText::expose)),
            ("license_number", self.license_number.as_ref().map(SecretText::expose)),
        ]
    }
}

/// An identity to create, for [`Request::VaultCreateIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentity {
    /// The item's name; not empty.
    pub name: String,
    /// The identity's own fields. Nested rather than flattened: serde buffers a flattened
    /// object in copies of its own, which would keep the secrets unwiped.
    #[serde(default, skip_serializing_if = "VaultIdentityFields::is_empty")]
    pub identity: VaultIdentityFields,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields, in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The folder, as for [`VaultLogin::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// What [`Request::VaultEditIdentity`] changes. A field left out keeps its value; an empty
/// text clears one, except the name.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultIdentityChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New values of the identity's own fields, nested as in [`VaultIdentity`].
    #[serde(default, skip_serializing_if = "VaultIdentityFields::is_empty")]
    pub identity: VaultIdentityFields,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Custom fields to set, as for [`VaultLoginChanges::fields`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<VaultCustomField>,
    /// Custom fields to remove, by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove_fields: Vec<String>,
    /// The new order of the custom fields, as for [`VaultLoginChanges::field_order`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_order: Option<Vec<String>>,
    /// Shown among the favorites, or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favorite: Option<bool>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

impl VaultIdentityChanges {
    /// What the changes touch, by their names here (`first_name`, `ssn`, ...),
    /// [`FOLDER_FIELD`], [`FIELD_ORDER_TOUCHED`], then the custom fields set and removed.
    /// Never a value.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        let mut named = vec![("name", self.name.is_some())];
        named.extend(self.identity.named().map(|(name, value)| (name, value.is_some())));
        named.push(("notes", self.notes.is_some()));
        named.push(("favorite", self.favorite.is_some()));
        named.push((FOLDER_FIELD, self.folder.is_some()));
        named.push((FIELD_ORDER_TOUCHED, self.field_order.is_some()));
        touched_names(&named, &self.fields, &self.remove_fields)
    }
}

/// The names in `named` that are set, then the custom fields set and removed, each once.
fn touched_names(
    named: &[(&str, bool)],
    fields: &[VaultCustomField],
    remove_fields: &[String],
) -> Vec<String> {
    let mut touched: Vec<String> =
        named.iter().filter(|(_, set)| *set).map(|(name, _)| (*name).to_owned()).collect();
    for name in fields.iter().map(|field| &field.name).chain(remove_fields) {
        if !touched.contains(name) {
            touched.push(name.clone());
        }
    }
    touched
}

/// What a generated password is made of, for [`Request::VaultGeneratePassword`]. The
/// default is 20 characters of all four classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PasswordRules {
    /// Number of characters.
    pub length: u32,
    /// Use and require `a` to `z`.
    pub lowercase: bool,
    /// Use and require `A` to `Z`.
    pub uppercase: bool,
    /// Use and require `0` to `9`.
    pub digits: bool,
    /// Use and require `!@#$%^&*`.
    pub symbols: bool,
    /// Leave out `l`, `I`, `O`, `0` and `1`.
    pub avoid_ambiguous: bool,
}

impl Default for PasswordRules {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// Answer to a write: the item as the server now holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultWritten {
    /// The item's name, after the write.
    pub item: String,
    /// The item's id: the new one, for a create.
    pub item_id: String,
    /// Why the vault on this device does not show the write yet: the sync after it did
    /// not go through. The write stands on the server; `chaveiro vault sync` brings it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The write deleted the item for good: it was a remove from a vault with no trash to
    /// move it to (a KeePass database with its recycle bin off), so `vault restore` cannot
    /// bring it back. An older daemon never sets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted_for_good: bool,
}

/// What [`Request::VaultExport`] writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultExportFormat {
    /// A Bitwarden JSON export, protected with a password unless the request says
    /// otherwise.
    BitwardenJson,
    /// A new KeePass database.
    Keepass,
}

/// Answer to [`Request::VaultExport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultExportReport {
    /// The vault, by its name in the configuration.
    pub vault: String,
    /// The file written.
    pub file: String,
    /// What it holds.
    pub counts: TransferCounts,
    /// What it does not get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<VaultTransferOmission>,
}

/// How [`Request::VaultImport`] reads its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultImportFormat {
    /// A Bitwarden JSON export, unencrypted or protected with a password.
    BitwardenJson,
    /// Comma separated values with a header row.
    Csv,
}

/// The column of a CSV file one field of the new items comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportColumn {
    /// The field: `name`, `username`, `password`, `uri`, `totp`, `notes`, `folder`,
    /// `favorite` or `type`.
    pub field: String,
    /// The header of the column.
    pub header: String,
}

/// The most names one list of a [`VaultImportReport`] holds; the counts are whole.
pub const MAX_TRANSFER_NAMES: usize = 50;

/// What a [`VaultImportReport`] leaves out, with the items or columns it touches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTransferOmission {
    /// What is lost.
    pub what: TransferLoss,
    /// How many items or columns.
    pub count: u32,
    /// Their names, at most [`MAX_TRANSFER_NAMES`]. Never a value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
}

/// Answer to [`Request::VaultImport`]: what was created, or would be.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportReport {
    /// The vault, by its name in the configuration.
    pub vault: String,
    /// What is created.
    #[serde(default)]
    pub counts: TransferCounts,
    /// The folders made, at most [`MAX_TRANSFER_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<String>,
    /// The names of the items the vault has already, at most [`MAX_TRANSFER_NAMES`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicates: Vec<String>,
    /// What the vault does not get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<VaultTransferOmission>,
    /// The items were written.
    #[serde(default, skip_serializing_if = "is_false")]
    pub imported: bool,
    /// The file is protected with a password, which was not asked: nothing is reported.
    #[serde(default, skip_serializing_if = "is_false")]
    pub needs_password: bool,
    /// Why this device does not show the write yet. It stands on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultMove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMoved {
    /// The item's name.
    pub item: String,
    /// The vault it left, by its name in the configuration.
    pub from: String,
    /// The original's id in `from`, now in its trash.
    pub from_id: String,
    /// The vault it is in now.
    pub to: String,
    /// The new item's id in `to`.
    pub to_id: String,
    /// The original was deleted for good: `from` has no trash (a KeePass database with its
    /// recycle bin off).
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted_for_good: bool,
    /// Why one of the two vaults on this device does not show its write yet: the sync after
    /// it did not go through. The writes stand on the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// The vaults that do not show it, by their names in the configuration: `to`, `from` or
    /// both. Empty with a [`sync_problem`](Self::sync_problem) from a daemon older than the
    /// field, which does not say.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_problem_vaults: Vec<String>,
    /// The item was merged into one that was already in `to`: `to_id` is that item's id, not
    /// a new one's. An older daemon never sets it, and never merges.
    #[serde(default, skip_serializing_if = "is_false")]
    pub merged: bool,
}

/// What to keep of one field of a merge that the two items hold differently:
/// [`Request::VaultMove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergePick {
    /// The field, as [`VaultMergeField::field`] names it.
    pub field: String,
    /// Which value stays.
    pub keep: VaultMergeKeep,
}

/// Which value of a field the two items hold differently stays in the merged item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VaultMergeKeep {
    /// The moved item's value replaces the target's. A password the target had goes to its
    /// history.
    Source,
    /// The target keeps its own value. A password of the moved item goes to the target's
    /// history.
    Target,
    /// The target keeps its own value, and the moved item's goes in a custom field named
    /// `<field> (from <vault>)`, the vault being the one the item leaves.
    Both,
}

impl VaultMergeKeep {
    /// The word a client says it by: `source`, `target` or `both`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Target => "target",
            Self::Both => "both",
        }
    }
}

/// Answer to [`Request::VaultMergePreview`]: the fields of two items, never their values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergePreview {
    /// The name of the item that moves.
    pub item: String,
    /// The name of the item it would merge into.
    pub into: String,
    /// The id of the item it would merge into.
    pub into_id: String,
    /// The fields either item holds, in the order a merge view shows them: the user name,
    /// the password, the TOTP seed, the notes, the fields of a card or an identity, the URIs
    /// and then the custom fields.
    pub fields: Vec<VaultMergeField>,
}

/// One field of two items about to merge, for [`VaultMergePreview`]: where it is and whether
/// the values are equal, never a value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMergeField {
    /// What a [`VaultMergePick`] names the field by: `username`, `password`, `totp`, `notes`,
    /// `uri:<n>` (counted from 1: the target's addresses in its order, then the moved item's
    /// that the target lacks) and `field:<name>` for a custom field. A card has `cardholder`,
    /// `brand`, `number`, `expiry` (month and year together) and `code`; an identity has
    /// `title`, `firstName`, `middleName`, `lastName`, `address1` to `address3`, `city`,
    /// `state`, `postalCode`, `country`, `company`, `email`, `phone`, `ssn`, `passportNumber`
    /// and `licenseNumber`, and its user name is `username`.
    pub field: String,
    /// The moved item holds it.
    pub in_source: bool,
    /// The target holds it.
    pub in_target: bool,
    /// Both hold it and the values are equal. An address is only ever on one side or equal.
    pub same: bool,
}

impl VaultMergeField {
    /// Both items hold the field with different values: a merge needs a pick for it.
    #[must_use]
    pub const fn conflicts(&self) -> bool {
        self.in_source && self.in_target && !self.same
    }
}

/// A new item of an organization, for [`Request::VaultCreateInCollections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
#[expect(
    clippy::large_enum_variant,
    reason = "a request holds it inline, as `VaultCreateIdentity` holds its identity"
)]
pub enum VaultNewItem {
    /// A login.
    Login(VaultLogin),
    /// A secure note.
    Note(VaultNote),
    /// A card.
    Card(VaultCard),
    /// An identity.
    Identity(VaultIdentity),
}

/// A collection of an organization, for [`Response::VaultCollections`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCollection {
    /// Its id.
    pub id: String,
    /// Its name; empty when it did not decrypt.
    pub name: String,
    /// Its organization's id.
    pub organization_id: String,
    /// Its organization's name, as the server sends it.
    pub organization: String,
}

/// A folder of a vault, for [`Response::VaultFolders`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolder {
    /// The folder's path: the names of the groups from just below the root group, with `/`
    /// between them. For a folder in the recycle bin (`trashed`), the path below the
    /// recycle bin, which is not named in it: a folder `Old` the bin holds is `Old`.
    pub path: String,
    /// How many items are in the folder and the folders under it.
    pub items: u32,
    /// The folder is in the recycle bin: only a restore names it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub trashed: bool,
}

/// Answer to [`Request::VaultFolderRename`], [`Request::VaultFolderMove`],
/// [`Request::VaultFolderRemove`] and [`Request::VaultFolderRestore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFolderWritten {
    /// The folder's path before the write, as [`VaultFolder::path`] gives it.
    pub folder: String,
    /// Where it is now: its new path, or for a removal that went to the recycle bin its path
    /// there, below the bin. Absent when the removal deleted it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub now_at: Option<String>,
    /// How many items were in it and the folders under it: what a removal took with it.
    pub items: u32,
    /// The write deleted the folder for good: the database has no recycle bin turned on, so
    /// a restore cannot bring it back.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted_for_good: bool,
    /// The write deleted an account's folder: its items are still there, in no folder.
    #[serde(default, skip_serializing_if = "is_false")]
    pub items_kept: bool,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultTrashEmpty`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultTrashEmptied {
    /// How many items were deleted, those in the folders of the bin included.
    pub items: u32,
    /// How many folders were deleted, those in the folders of the bin included.
    pub folders: u32,
    /// How many items stay in the trash of a server account because they cannot be deleted
    /// from here: those of an organization.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub left: u32,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// Answer to [`Request::VaultHistory`]: what the earlier versions of an item differ in. A
/// value never travels in it, so that a list shows no old password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistory {
    /// The item's id.
    pub id: String,
    /// The item's name.
    pub item: String,
    /// The versions, oldest first. Empty for an item that was never changed.
    pub versions: Vec<VaultHistoryVersion>,
}

/// One earlier version of an item, for [`VaultHistory`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistoryVersion {
    /// What a request names it by: 1 for the oldest. A version goes on keeping its number
    /// as the item is changed, since a new one comes last; a removal renumbers the ones
    /// after it.
    pub number: u32,
    /// When it was saved, RFC 3339 in UTC; absent when the file does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<String>,
    /// What it differs from the item in as it is now, in the order of the item's fields.
    /// Empty for a version equal to the item.
    pub differs: Vec<VaultHistoryField>,
}

/// A part of an item that an earlier version holds otherwise, for [`VaultHistoryVersion`]:
/// the part, never its value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "field", rename_all = "kebab-case")]
pub enum VaultHistoryField {
    /// The item's name.
    Title,
    /// The user name.
    UserName,
    /// The password.
    Password,
    /// The address.
    Url,
    /// The notes.
    Notes,
    /// A custom field, by its name.
    Custom {
        /// The field's name.
        name: String,
    },
    /// An attachment, by its name: present in one and not the other, or with other bytes.
    Attachment {
        /// The attachment's name.
        name: String,
    },
    /// The tags.
    Tags,
    /// Something else of the entry, such as its icon, colours, expiry or auto-type. Also what
    /// a newer daemon names that this one does not know.
    #[serde(other)]
    Other,
}

/// Answer to [`Request::VaultHistoryRestore`] and [`Request::VaultHistoryRemove`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultHistoryWritten {
    /// The item's name.
    pub item: String,
    /// The version restored or removed; absent when a removal took every one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number: Option<u32>,
    /// How many versions a removal deleted; 0 for a restore.
    pub removed: u32,
    /// How many versions the item has now.
    pub versions: u32,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// What a [`Request::VaultKeepassSettingsSet`] changes: each field absent leaves the
/// setting as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettingsChanges {
    /// The database's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The database's description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The cipher: `aes256`, `chacha20` or `twofish`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// The compression: `gzip` or `none`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression: Option<String>,
    /// The key derivation function: `argon2id`, `argon2d` or `aes-kdf`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<String>,
    /// Argon2 memory in KiB, exactly as the file holds it, so what is shown can be sent back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_kib: Option<u64>,
    /// Argon2 passes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u64>,
    /// Argon2 lanes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    /// AES-KDF rounds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_rounds: Option<u64>,
    /// Take the KeePassXC defaults for the key derivation (Argon2id, 64 MiB, 10 passes, 2
    /// lanes) before the other `kdf` fields apply.
    #[serde(default, skip_serializing_if = "is_false")]
    pub kdf_defaults: bool,
    /// The recycle bin is used when an item is deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin: Option<bool>,
    /// The folder that is the recycle bin from now on, by its path from the top level as
    /// [`KeepassSettings::recycle_bin_group`] shows it (or by its folder id), so what is
    /// shown can be sent back. What the old bin holds stays where it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin_group: Option<String>,
    /// How many earlier versions an item keeps; -1 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_max_items: Option<i64>,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history_max_size: Option<i64>,
}

/// Answer to [`Request::VaultKeepassSettings`]: the settings of the database, no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettings {
    /// The database file.
    pub path: String,
    /// The format, as `KDBX 4.0`.
    pub format: String,
    /// The database's name.
    pub name: String,
    /// The database's description.
    pub description: String,
    /// The cipher, as [`KeepassSettingsChanges::cipher`] names it.
    pub cipher: String,
    /// The compression, as [`KeepassSettingsChanges::compression`] names it.
    pub compression: String,
    /// The key derivation, in words.
    pub key_derivation: String,
    /// The key derivation function, as [`KeepassSettingsChanges::kdf`] names it.
    pub kdf: String,
    /// Argon2 memory in KiB, exactly as the file holds it; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_memory_kib: Option<u64>,
    /// Argon2 passes; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_iterations: Option<u64>,
    /// Argon2 lanes; absent for AES-KDF.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_parallelism: Option<u32>,
    /// AES-KDF rounds; absent for Argon2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf_rounds: Option<u64>,
    /// The recycle bin is on.
    pub recycle_bin: bool,
    /// The folder the bin is, by its path from the top level (`Archive/Bin`); absent when
    /// the file names none yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recycle_bin_group: Option<String>,
    /// How many earlier versions an item keeps; -1 for no limit.
    pub history_max_items: i64,
    /// How many bytes of earlier versions an item keeps; -1 for no limit.
    pub history_max_size: i64,
}

/// Answer to [`Request::VaultKeepassSettingsSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassSettingsChanged {
    /// The settings that changed, by name as the dialog gave them: `key-derivation`,
    /// `cipher`, `history-max-items` and so on.
    pub changed: Vec<String>,
    /// The settings now.
    pub settings: KeepassSettings,
    /// Lowering a history limit deletes the older versions the next time an item is saved.
    #[serde(default, skip_serializing_if = "is_false")]
    pub prunes_history: bool,
    /// Why the vault on this device does not show the write yet, as for
    /// [`VaultWritten::sync_problem`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
}

/// An SSH key item to create, for [`Request::VaultCreateSshKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultNewSshKey {
    /// The item's name; not empty.
    pub name: String,
    /// Where the key comes from.
    pub material: SshKeyMaterial,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// Shown among the favorites.
    #[serde(default, skip_serializing_if = "is_false")]
    pub favorite: bool,
    /// The policy the item carries in its `chaveiro.*` custom fields. A setting left out
    /// takes the vault default.
    #[serde(default, skip_serializing_if = "VaultSshKeyPolicy::is_empty")]
    pub policy: VaultSshKeyPolicy,
    /// The folder the item goes in: its exact name for an account's folder, its group path
    /// such as `Work/Servers` for a KeePass database. Absent or empty puts it in no folder.
    /// A daemon older than [`capability::NEW_KEY_FOLDER`] ignores it, so a client sends one
    /// only to a daemon that lists that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
}

/// Where the key of a [`VaultNewSshKey`] comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeyMaterial {
    /// The daemon generates a key, once the user approved: `{"generate":{"algorithm":
    /// "ed25519"}}`. Only `ed25519` is generated.
    Generate {
        /// The key type.
        algorithm: String,
    },
    /// A key the client read: `{"import":{"private_key":"-----BEGIN OPENSSH…"}}`.
    Import {
        /// The private key as an unencrypted OpenSSH PEM. The daemon derives the public
        /// key and the fingerprint from it.
        private_key: SecretText,
    },
    /// A key file the client read and did not decrypt, with its passphrase:
    /// `{"import-file":{"contents":"-----BEGIN OPENSSH…","passphrase":"…"}}`. The daemon
    /// decrypts it before its dialog, so the dialog shows the key's real fingerprint and a
    /// wrong passphrase opens none: it answers [`ErrorCode::WrongPassphrase`]. Both texts
    /// travel on this line, which this crate wipes. Only a daemon that lists
    /// [`capability::IMPORT_KEY_FILE`] knows it.
    ImportFile {
        /// The file as read, at most 64 KiB.
        contents: SecretText,
        /// The passphrase, for a file that has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase: Option<SecretText>,
        /// The file's name without its directory and extension: the item's name when the
        /// request gives none and the key has no comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        file_name: Option<String>,
    },
}

/// The policy settings of a new vault SSH key, as the configuration writes them: `gate =
/// "none"`, `retain = "8h"`, `origins = ["local", "wsl"]`. Each set one becomes a
/// `chaveiro.<setting>` custom field of the item, lists joined with commas.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultSshKeyPolicy {
    /// `none`, `confirm` or `master`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    /// `never`, `session` or a duration such as `8h`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain: Option<String>,
    /// As `retain`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retain: Option<String>,
    /// `screen-lock`, `suspend`, `logout`; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relock_on: Option<Vec<String>>,
    /// `local`, `wsl`, `container`, `unknown`, `forwarded:<host>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origins: Option<Vec<String>>,
    /// `any` or `gui-only`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Whether the dialog offers a burst.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<bool>,
    /// `off` or the longest signing session, such as `1h`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_session: Option<String>,
}

impl VaultSshKeyPolicy {
    /// Whether no setting is given.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The settings given, as (setting, value) in the order the configuration lists them:
    /// `("gate", "none")`, `("origins", "local,wsl")`.
    #[must_use]
    pub fn settings(&self) -> Vec<(&'static str, String)> {
        let list = |items: &Option<Vec<String>>| items.as_ref().map(|items| items.join(","));
        [
            ("gate", self.gate.clone()),
            ("retain", self.retain.clone()),
            ("max_retain", self.max_retain.clone()),
            ("relock_on", list(&self.relock_on)),
            ("origins", list(&self.origins)),
            ("prompt", self.prompt.clone()),
            ("burst", self.burst.map(|burst| burst.to_string())),
            ("sign_session", self.sign_session.clone()),
        ]
        .into_iter()
        .filter_map(|(setting, value)| value.map(|value| (setting, value)))
        .collect()
    }
}

/// What [`Request::VaultEditSshKey`] changes. A field left out keeps its value; empty notes
/// clear them. The key, its public half and anything else the item holds stay as they are.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultSshKeyChanges {
    /// A new name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// New notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<SecretText>,
    /// The folder to move the item to, as for [`VaultLoginChanges::folder`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// The policy settings to set, each written to its `chaveiro.<setting>` field as
    /// [`VaultNewSshKey::policy`] writes them. A setting left out keeps what the item has.
    #[serde(default, skip_serializing_if = "VaultSshKeyPolicy::is_empty")]
    pub policy: VaultSshKeyPolicy,
    /// The policy settings to take out of the item, by the names of
    /// [`PolicySetting`](chaveiro_core::policy_change::PolicySetting): the key then takes the vault default for each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reset_policy: Vec<String>,
}

impl VaultSshKeyChanges {
    /// What the changes touch: `name`, `notes`, [`FOLDER_FIELD`], then the `chaveiro.*`
    /// field of each policy setting set or reset. Never a value. Empty when nothing changes.
    #[must_use]
    pub fn touched(&self) -> Vec<String> {
        let mut touched: Vec<String> = [
            ("name", self.name.is_some()),
            ("notes", self.notes.is_some()),
            (FOLDER_FIELD, self.folder.is_some()),
        ]
        .iter()
        .filter(|(_, set)| *set)
        .map(|(name, _)| (*name).to_owned())
        .collect();
        let settings = self.policy.settings().into_iter().map(|(setting, _)| setting);
        for setting in settings.chain(self.reset_policy.iter().map(String::as_str)) {
            let field = format!("chaveiro.{setting}");
            if !touched.contains(&field) {
                touched.push(field);
            }
        }
        touched
    }
}

/// Answer to [`Request::VaultCreateSshKey`]: the item as the server now holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSshKeyCreated {
    /// The item's name.
    pub item: String,
    /// The new item's id.
    pub item_id: String,
    /// The public key as a line for `authorized_keys`.
    pub public_key: String,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// The algorithm in words: `ED25519`, `RSA 3072`.
    pub algorithm: String,
    /// The sync after the write did not go through: the item stands on the server, and
    /// `chaveiro vault sync` brings it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_problem: Option<String>,
    /// Whether the agent serves the key now, as it stood once the key list was rebuilt.
    pub served: bool,
    /// Why it does not, when it does not: the sync failed, or another key the agent
    /// serves is the same key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_served: Option<String>,
}

/// Answer to [`Request::VaultApproveSource`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSourceApproved {
    /// The vaults approved, each with the source it reads now.
    pub approved: Vec<ApprovedVaultSource>,
    /// The baseline on disk names every one of them now, so the next start trusts them
    /// too. False when some vault was not in the baseline: it is trusted for this run only,
    /// and a reload approves the rest.
    #[serde(default, skip_serializing_if = "is_false")]
    pub recorded: bool,
}

/// One vault of a [`VaultSourceApproved`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedVaultSource {
    /// The vault's name in the configuration.
    pub vault: String,
    /// What it reads, whole: the server and account, or the database path.
    pub source: String,
}

/// What the vault of a [`Request::VaultSetup`] reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum NewVaultSource {
    /// An account on a server that speaks the Bitwarden client API.
    Bitwarden {
        /// The server's address.
        server: String,
        /// The account, when the configuration should name it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
    },
    /// A KeePass database that exists.
    Keepass {
        /// Absolute, or under `~/`.
        path: String,
        /// The key file it also needs, written as `path` is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
    },
}

/// Answer to [`Request::VaultKeepassCreate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassCreated {
    /// The new database file.
    pub path: String,
    /// The key file it also needs, when it takes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// The key file was made for it. Without a copy of it the database does not open.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_created: bool,
    /// The key derivation it is saved with, in words.
    pub key_derivation: String,
}

/// Answer to [`Request::VaultKeepassChangeKey`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepassKeyChanged {
    /// The database file.
    pub path: String,
    /// The master password changed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub password_changed: bool,
    /// The key file it needs now, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<String>,
    /// The key file is another than before, or the database needs none any more: the
    /// configuration's `key_file` has to say so before the daemon next starts.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_changed: bool,
    /// The key file was made for it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub key_file_created: bool,
    /// Quick unlock was on and is now off: what it kept opened the old key only.
    #[serde(default, skip_serializing_if = "is_false")]
    pub quick_unlock_turned_off: bool,
    /// The vault is locked now: it was locked or unlocked again while the file was saved,
    /// or another program saved right after. The file holds the new key all the same.
    #[serde(default, skip_serializing_if = "is_false")]
    pub vault_locked: bool,
    /// The directory of the copies the daemon made of the database before, which still open
    /// with the old key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_copies: Option<String>,
}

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

/// Something that does not work.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// What kind of thing is wrong, for programs that count or sort problems. `None` from
    /// a daemon older than the field: the [`subject`](Self::subject) is then all there is
    /// to go by, and a key may be named like any other subject. A daemon that has the
    /// field always sets it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ProblemKind>,
    /// What it is about, for people: a key name, `hardening`, `vault`, or the setting a
    /// reload could not apply. Programs go by [`kind`](Self::kind), because a key can have
    /// any name, including the ones the daemon uses for its own problems.
    pub subject: String,
    /// What is wrong.
    pub message: String,
    /// The reason behind [`message`](Self::message), where the daemon explains it in a
    /// sentence a client can word in its own language. Absent for a diagnostic, and from
    /// a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explanation: Option<Explanation>,
}

/// What a [`Problem`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ProblemKind {
    /// A configured key, from a file or from the vault, or a vault item that is an SSH
    /// key, that the daemon does not serve. The subject is the key's name.
    Key,
    /// The vault the configuration names could not be opened at start, so none of its
    /// keys can be served.
    Vault,
    /// A setting a reload cannot change in a running daemon: the prompter program or the
    /// vault server. The daemon keeps what it started with until it is restarted.
    Agent,
    /// A key's SSH user certificate that the daemon does not offer: expired, not yet valid,
    /// for another key, a host certificate or a file that does not parse. The key itself is
    /// served all the same. The subject is the key's name.
    Certificate,
    /// A protection of the daemon's own process that did not apply.
    Hardening,
    /// A program the daemon starts, the dialog or the window, that it will not start: it
    /// changed since the daemon started. The subject is the program's file name.
    Helper,
    /// The baseline the daemon holds the configuration to cannot be trusted or cannot be
    /// read, or the file loosens it and the user has not approved that. The subject is
    /// `configuration`.
    Configuration,
    /// A kind from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// One SSH key the daemon serves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKey {
    /// The configured name.
    pub name: String,
    /// `SHA256:...` fingerprint.
    pub fingerprint: String,
    /// The algorithm in words: `ED25519`, `ECDSA P-256`, `RSA 3072`.
    pub algorithm: String,
    /// The public key as a line for `authorized_keys`.
    pub public_key: String,
    /// Where the private half lives.
    pub source: SshKeySource,
    /// Locked or unlocked.
    #[serde(flatten)]
    pub state: SshKeyState,
    /// Whether a passphrase protects the key file, so that [`Request::SshUnlock`] has
    /// something to unlock. `false` for a file loaded with `allow_unencrypted` and for a
    /// vault key. `None` from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<bool>,
    /// The policy in effect.
    pub policy: SshKeyPolicy,
    /// Whether and how far [`Request::SshSetPolicy`] may change the policy. `None` from a
    /// daemon that cannot edit policies: a client then offers no editing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_edit: Option<SshKeyPolicyEdit>,
    /// The key's SSH user certificate, when it has one or a certificate that cannot be used
    /// was found. Absent for a key with none, and from a daemon older than the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<SshKeyCertificate>,
}

/// How long before a certificate ends a client starts to warn about it, in seconds.
pub const CERTIFICATE_EXPIRY_WARNING_SECONDS: u64 = 24 * 60 * 60;

/// A key's SSH user certificate, as the daemon read it. The daemon does not verify the
/// authority's signature, and the texts are whatever the authority wrote: the daemon removes
/// control and direction-changing characters from them, and a client still shows them as
/// text it did not choose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyCertificate {
    /// Whether the daemon offers it.
    pub state: SshKeyCertificateState,
    /// Why the daemon does not offer it, for a state other than
    /// [`SshKeyCertificateState::Offered`]: what was expected and what was found.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// What the certificate says. Absent when the daemon could not read one
    /// ([`SshKeyCertificateState::Unusable`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<SshKeyCertificateDetails>,
}

/// Whether the daemon offers a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SshKeyCertificateState {
    /// Listed beside the key: it is for the key, for a user, and valid now.
    Offered,
    /// Its validity has ended.
    Expired,
    /// Its validity has not begun.
    NotYetValid,
    /// A certificate was named or found beside the key and cannot be used: it does not
    /// parse, is for a host, is for another key, or the file is missing.
    Unusable,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// What a certificate says about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyCertificateDetails {
    /// The key id the authority gave it.
    pub key_id: String,
    /// The serial number.
    pub serial: u64,
    /// The user names it is good for. Empty means any user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    /// When it becomes valid, in seconds since the Unix epoch.
    pub valid_after: u64,
    /// When it stops being valid, in seconds since the Unix epoch. Absent for a certificate
    /// that does not end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_before: Option<u64>,
    /// `SHA256:...` fingerprint of the authority's public key.
    pub authority: String,
}

impl SshKeyCertificate {
    /// Whether the certificate is offered and ends within `seconds` of `now` (Unix time): the
    /// moment a client starts to warn.
    #[must_use]
    pub fn ends_within(&self, now: u64, seconds: u64) -> bool {
        self.state == SshKeyCertificateState::Offered
            && self
                .details
                .as_ref()
                .and_then(|details| details.valid_before)
                .is_some_and(|end| end.saturating_sub(now) <= seconds)
    }
}

/// What an edit of a key's policy may do.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SshKeyPolicyEdit {
    /// For a vault key, the policy the item carries: the loosest an edit can ask for,
    /// setting by setting. `None` for a key file, which has no ceiling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceiling: Option<SshKeyPolicy>,
    /// Why the policy cannot be edited now, such as a locked vault; `None` when it can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked: Option<String>,
}

/// Where the private half of an SSH key lives.
///
/// The prompt contract's [`KeySource`] with room for one a newer daemon names: a prompter
/// that does not know the source has to deny, and a client has every other key to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SshKeySource {
    /// An encrypted file on this device.
    File,
    /// An item in the vault.
    Vault,
    /// A FIDO security key.
    SecurityKey,
    /// The machine's TPM.
    Tpm,
    /// This Mac's Secure Enclave.
    SecureEnclave,
    /// A source from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

impl SshKeySource {
    /// Whether a device signs for the key, so that nothing is unlocked or kept in the
    /// daemon.
    #[must_use]
    pub const fn is_device(self) -> bool {
        matches!(self, Self::SecurityKey | Self::Tpm | Self::SecureEnclave)
    }
}

impl From<KeySource> for SshKeySource {
    fn from(source: KeySource) -> Self {
        match source {
            KeySource::File => Self::File,
            KeySource::Vault => Self::Vault,
            KeySource::SecurityKey => Self::SecurityKey,
            KeySource::Tpm => Self::Tpm,
            KeySource::SecureEnclave => Self::SecureEnclave,
        }
    }
}

/// Whether a key is decrypted in the daemon's memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum SshKeyState {
    /// The secret has to be typed before the next use.
    Locked,
    /// Decrypted in memory.
    Unlocked {
        /// Seconds until the key locks itself. `None` when only a lock, a session event
        /// or the end of the daemon ends it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_seconds: Option<u64>,
    },
    /// Kept by a device, such as a security key, that signs when asked: nothing is
    /// decrypted, so there is nothing to unlock or lock.
    OnDevice,
    /// A state from a newer daemon that this build does not know.
    #[serde(other)]
    Other,
}

/// A key's policy, each value written as the configuration file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshKeyPolicy {
    /// What every signature requires: `none`, `confirm`, `passphrase` or `master`.
    pub gate: String,
    /// The retention selected when the unlock dialog opens: `never`, `8h`, `session`.
    pub retain: String,
    /// The longest retention the dialog offers.
    pub max_retain: String,
    /// Session events that lock the key: `screen-lock`, `suspend`, `logout`.
    pub relock_on: Vec<String>,
    /// Where requests may come from: `local`, `wsl`, `container`, `forwarded:<host>`, `unknown`.
    pub origins: Vec<String>,
    /// Whether only a graphical prompter may approve.
    pub gui_only: bool,
    /// Whether the dialog offers "allow this process for a short time".
    pub burst: bool,
    /// `off`, or the longest signing session the dialog of a file signature offers. A
    /// client that does not send it turns it off.
    #[serde(default = "sign_session_off")]
    pub sign_session: String,
}

fn sign_session_off() -> String {
    "off".to_owned()
}

/// A signing session in force: see `chaveiro status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignSessionStatus {
    /// The key's name.
    pub key: String,
    /// Where the requests it covers come from, as the audit log names it.
    pub origin: String,
    /// The SSHSIG namespace, such as `git`.
    pub namespace: String,
    /// The program it covers, with everything it starts.
    pub program: String,
    /// Its process id, as its own system numbers it.
    pub pid: u32,
    /// Seconds it has left.
    pub remaining_seconds: u64,
}

/// A question the daemon asks through the client, to be answered from its terminal. See
/// [Asking in the client's terminal](crate#asking-in-the-clients-terminal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalAsk {
    /// The secret wanted.
    pub ask: TerminalSecret,
    /// What it will be used for.
    pub action: TerminalAction,
    /// What it is about.
    pub subject: TerminalSubject,
    /// Where the user finds the code, for [`TerminalSecret::Code`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_source: Option<TerminalCodeSource>,
    /// Why the previous answer was not accepted, when this ask repeats one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ///
    /// In English, as [`TerminalAsk::details`] is. A client that words it itself reads
    /// [`TerminalAsk::rejection`] and shows this only when it cannot.
    pub rejected: Option<String>,
    /// Why the previous answer was not accepted, as a value for a client to word in its
    /// language: the reason beside the English sentence of [`TerminalAsk::rejected`]. Absent
    /// for a sentence that has no such reason, and from a daemon older than the field, and
    /// then `rejected` is shown as it is; a reason the client does not know reads as
    /// [`Rejection::Other`] and `rejected` is shown in its place. A client older than the
    /// field ignores it. It holds no secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<Rejection>,
    /// Lines to read before answering, as the dialog would show them: the policy of a new
    /// SSH key, for one. In English: the daemon speaks no other language, so a client that
    /// words the lines itself reads [`TerminalAsk::detail_messages`] and shows these only
    /// for a line it cannot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
    /// The lines of [`TerminalAsk::details`] as messages, one for each and in the same order,
    /// for a client to word in its language. Empty from a daemon older than the field, and
    /// then every line is read as it is in `details`; a message the client does not know
    /// reads as [`TerminalDetail::Other`], and its line of `details` is shown in its place.
    /// A client older than the field ignores it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub detail_messages: Vec<TerminalDetail>,
    /// The name of the vault the ask is about, when the daemon serves several: the client
    /// shows it first, as the dialog does. Absent with one vault, and for an ask about no
    /// vault. A client older than it ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// The word the user types, before the secret is read, to go on: the client shows the
    /// details, asks for the word, and answers [`TerminalAnswer::Refused`] without reading
    /// the secret unless the user types it back (whatever the case of its ASCII letters).
    /// A blank word cannot be confirmed, so it is refused. Friction only: see
    /// [A step before the secret](crate#a-step-before-the-secret). The daemon sends it
    /// only to a client that offered [`IncomingRequest::terminal_confirm`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_word: Option<String>,
}

/// The secret a [`TerminalAsk`] wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TerminalSecret {
    /// The passphrase of a key file.
    Passphrase,
    /// The master password of the vault.
    MasterPassword,
    /// A one-time code for the second step of a login. It is short-lived, so the client
    /// may show it as it is typed.
    Code,
    /// A new password for a KeePass database. The client asks for it twice and sends it
    /// once both match, hidden like the others. A client older than it reads
    /// [`TerminalSecret::Other`] and refuses.
    NewPassword,
    /// A kind from a newer daemon.
    #[serde(other)]
    Other,
}

/// What the secret of a [`TerminalAsk`] is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TerminalAction {
    /// Unlock a key or the vault for later use.
    Unlock,
    /// Log in to the vault's account on this device.
    Login,
    /// Read a field of a vault item.
    Reveal,
    /// Save a login item of the vault: a new one, or changes to one.
    Save,
    /// Save a new SSH key item to the vault.
    SaveSshKey,
    /// Move an item of the vault to the trash.
    Trash,
    /// Save a secure note, card or identity: a new one, or changes to one. A client older
    /// than it reads [`TerminalAction::Other`].
    SaveItem,
    /// Bring an item of the vault back from the trash. A client older than it reads
    /// [`TerminalAction::Other`].
    Restore,
    /// Bring an SSH key item back from the trash, which the agent then serves again under
    /// the policy in the ask's details. A client older than it reads
    /// [`TerminalAction::Other`].
    RestoreSshKey,
    /// Delete an item of the vault for good, which a vault with no trash to move it to does
    /// for a remove. A client older than it reads [`TerminalAction::Other`].
    Delete,
    /// Create the KeePass database in the subject. A client older than it reads
    /// [`TerminalAction::Other`].
    CreateDatabase,
    /// Change the master key of the KeePass database in the subject. A client older than
    /// it reads [`TerminalAction::Other`].
    ChangeKey,
    /// Move the item in the subject to another vault; the ask's details name both vaults.
    /// For a [`TerminalSubject::VaultFolder`], move the folder into another one; the ask's
    /// details name where. A client older than it reads [`TerminalAction::Other`].
    Move,
    /// Rename the folder in the subject; the ask's details give the new name. A client
    /// older than it reads [`TerminalAction::Other`].
    Rename,
    /// Approve the vault sources the ask's details list, on the master password of the vault
    /// in the subject. A client older than it reads [`TerminalAction::Other`], and shows the
    /// details above a plain master password prompt.
    ApproveSource,
    /// Delete everything in the recycle bin of the KeePass database in the subject, for
    /// good; the ask's details say how much. A client older than it reads
    /// [`TerminalAction::Other`].
    EmptyTrash,
    /// Bring an earlier version of the item in the subject back; the ask's details say
    /// which and what changes. A client older than it reads [`TerminalAction::Other`].
    RestoreHistory,
    /// Delete earlier versions of the item in the subject for good; the ask's details say
    /// which. A client older than it reads [`TerminalAction::Other`].
    RemoveHistory,
    /// Create the items of a file; the ask's details count them. A client older than it
    /// reads [`TerminalAction::Other`].
    Import,
    /// Read the protected export file in the subject. A client older than it reads
    /// [`TerminalAction::Other`].
    OpenImport,
    /// Write the items of a vault to a file.
    Export,
    /// Change settings of the KeePass database in the subject; the ask's details list each
    /// with its value before and after. A client older than it reads
    /// [`TerminalAction::Other`].
    ChangeSettings,
    /// Search the notes and text fields of the vault in the subject; the ask's details
    /// give the words. A client older than it reads [`TerminalAction::Other`].
    Search,
    /// Start the program in the subject with vault fields in its environment.
    Run,
    /// An action from a newer daemon.
    #[serde(other)]
    Other,
}

/// What a [`TerminalAsk`] is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TerminalSubject {
    /// An SSH key.
    SshKey {
        /// The configured name.
        name: String,
        /// `SHA256:...` fingerprint.
        fingerprint: String,
        /// The algorithm in words: `ED25519`, `RSA 3072`.
        algorithm: String,
    },
    /// The vault as a whole.
    Vault {
        /// The account, usually an email address.
        account: String,
        /// The server it lives on.
        server: String,
    },
    /// One field of a vault item.
    VaultField {
        /// The item, as named.
        item: String,
        /// The field, as named.
        field: String,
    },
    /// A vault item as a whole, for a write.
    VaultItem {
        /// The item's name.
        item: String,
    },
    /// An organization's item as a whole, for a write. A client older than it reads
    /// [`TerminalSubject::Other`].
    OrganizationItem {
        /// The item's name.
        item: String,
        /// The organization's name.
        organization: String,
    },
    /// A new item of an organization. A client older than it reads
    /// [`TerminalSubject::Other`].
    NewOrganizationItem {
        /// The item's name.
        item: String,
        /// The organization's name.
        organization: String,
        /// The names of the collections it goes in.
        collections: Vec<String>,
    },
    /// A KeePass database file. A client older than it reads [`TerminalSubject::Other`].
    Database {
        /// The file.
        path: String,
    },
    /// A folder of a vault, for a write. A client older than it reads
    /// [`TerminalSubject::Other`].
    VaultFolder {
        /// The folder's path, with `/` between the names of its groups.
        folder: String,
    },
    /// A program that is to get vault fields, for [`TerminalAction::Run`].
    Program {
        /// The program's file.
        program: String,
        /// What it gets, one `VARIABLE: field of item` line each.
        fields: Vec<String>,
    },
    /// A subject from a newer daemon.
    #[serde(other)]
    Other,
}

/// Where the user finds the code a [`TerminalAsk`] asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum TerminalCodeSource {
    /// An authenticator app.
    Authenticator,
    /// An email the server sent as the second step.
    Email {
        /// The address it went to, as far as the server reveals it: `j***@example.com`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        address: Option<String>,
    },
    /// An email the server sent because it has not seen this device before.
    NewDevice,
    /// A YubiKey, which types a one-time password when touched.
    #[serde(rename = "yubikey")]
    YubiKey,
    /// A source from a newer daemon.
    #[serde(other)]
    Other,
}

/// The client's reply to a [`TerminalAsk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "kebab-case")]
pub enum TerminalAnswer {
    /// What the user typed.
    Secret {
        /// The secret.
        secret: SecretText,
    },
    /// The user declined, or the client cannot ask this question.
    Refused,
}

/// A request as the daemon reads it, with what its client offers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingRequest {
    /// The request.
    pub request: Request,
    /// True when the client can ask the user in its terminal.
    pub terminal: bool,
    /// True when the client also makes the user type a [`TerminalAsk::confirm_word`]
    /// before it reads the secret. Only a client that offers its terminal can offer it.
    pub terminal_confirm: bool,
    /// The vault a vault request is for, by the name the configuration gives it. `None`
    /// for the default vault: the one named `default`, or the only one. A daemon that
    /// does not list [`capability::VAULT_NAMES`] reads every request as for that one.
    pub vault: Option<String>,
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Reads one line of at most `limit` bytes, without its newline. `Ok(None)` when the
/// stream ended before a new line started. The line may carry a secret, so it is wiped
/// when dropped.
fn read_line(
    source: &mut impl BufRead,
    limit: usize,
    what: &str,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let limit = LineLimit::BeforeNewline(limit);
    let line = wiped_line::read(source, LINE_CAPACITY, limit, what)?;
    Ok(line.map(|mut line| {
        line.pop();
        line
    }))
}

/// What a line buffer starts with: a status, a request or a typed secret fits, so most
/// lines never grow.
const LINE_CAPACITY: usize = 1024;

fn write_line<T: Serialize>(sink: &mut impl Write, message: &T) -> io::Result<()> {
    let line = wiped_line::serialize(message, LINE_CAPACITY)?;
    sink.write_all(&line)?;
    sink.flush()
}

/// How much a [`WipingBufReader`] reads from its stream at once.
const READ_BUFFER_CAPACITY: usize = 8 * 1024;

/// A buffered reader for connections that carry secrets. Unlike [`io::BufReader`], it wipes
/// the bytes of its buffer as they are consumed, and the whole buffer when dropped, so a
/// line read through it leaves no copy behind once its own buffer is wiped. Bytes read but
/// not yet consumed (the start of the next line) stay until they are.
#[derive(Debug)]
pub struct WipingBufReader<S> {
    inner: S,
    buffer: Zeroizing<Box<[u8]>>,
    /// The unconsumed bytes are `buffer[start..end]`.
    start: usize,
    end: usize,
}

impl<S> WipingBufReader<S> {
    /// Reads from `inner`.
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            buffer: Zeroizing::new(vec![0; READ_BUFFER_CAPACITY].into_boxed_slice()),
            start: 0,
            end: 0,
        }
    }

    /// The stream, to write to it.
    pub const fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }

    /// The stream.
    pub const fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Gives the stream back; bytes read but not consumed are wiped and lost.
    pub fn into_inner(self) -> S {
        self.inner
    }

    /// The bytes read from the stream and not consumed yet.
    #[must_use]
    pub fn buffer(&self) -> &[u8] {
        self.buffer.get(self.start..self.end).unwrap_or_default()
    }

    /// The whole buffer, consumed or not, for tests that check what it still holds.
    #[cfg(test)]
    fn whole_buffer(&self) -> &[u8] {
        &self.buffer
    }
}

impl<S: Read> Read for WipingBufReader<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = available.len().min(out.len());
        if let (Some(target), Some(source)) = (out.get_mut(..count), available.get(..count)) {
            target.copy_from_slice(source);
        }
        self.consume(count);
        Ok(count)
    }
}

impl<S: Read> BufRead for WipingBufReader<S> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.start == self.end {
            // Everything read was consumed, and so wiped: start over at the front.
            self.start = 0;
            self.end = 0;
            self.end = self.inner.read(&mut self.buffer)?;
        }
        Ok(WipingBufReader::buffer(self))
    }

    fn consume(&mut self, amount: usize) {
        let end = self.start.saturating_add(amount).min(self.end);
        if let Some(consumed) = self.buffer.get_mut(self.start..end) {
            consumed.zeroize();
        }
        self.start = end;
    }
}

/// A request as it travels: the version and what the client offers, beside the request's
/// own fields.
#[derive(Serialize)]
struct OutgoingRequest<'a> {
    version: u32,
    #[serde(skip_serializing_if = "is_false")]
    terminal: bool,
    /// Sent only beside `terminal`, by a client that honors a [`TerminalAsk::confirm_word`].
    #[serde(skip_serializing_if = "is_false")]
    terminal_confirm: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    vault: Option<&'a str>,
    #[serde(flatten)]
    request: &'a Request,
}

/// The fields every request may have besides its own, read before the rest so that a
/// request from another version is answered with what is wrong instead of with a parse
/// error.
#[derive(Deserialize)]
struct RequestHead {
    version: Option<u64>,
    request: Option<String>,
    terminal: Option<bool>,
    terminal_confirm: Option<bool>,
    vault: Option<String>,
}

/// Writes `request` as one line.
pub fn write_request(sink: &mut impl Write, request: &Request) -> io::Result<()> {
    write_line(
        sink,
        &OutgoingRequest {
            version: PROTOCOL_VERSION,
            terminal: false,
            terminal_confirm: false,
            vault: None,
            request,
        },
    )
}

/// Reads the next request.
///
/// - `Ok(None)`: the client closed the connection.
/// - `Ok(Some(Ok(request)))`: a request to carry out.
/// - `Ok(Some(Err(error)))`: a line that is not a request this daemon serves. The caller
///   answers with the error and may go on reading.
///
/// # Errors
///
/// The stream failed, or a line is longer than [`MAX_REQUEST_LENGTH`] or was cut short;
/// the connection is of no further use.
pub fn read_request(
    source: &mut impl BufRead,
) -> io::Result<Option<Result<IncomingRequest, ControlError>>> {
    let Some(line) = read_line(source, MAX_REQUEST_LENGTH, "control request")? else {
        return Ok(None);
    };
    Ok(Some(decode_request(&line)))
}

/// Writes `ask` as one line, before the response to the request it belongs to.
pub fn write_terminal_ask(sink: &mut impl Write, ask: &TerminalAsk) -> io::Result<()> {
    write_line(sink, ask)
}

/// Reads the client's answer to a [`TerminalAsk`]. `Ok(None)` when the client closed the
/// connection instead. The line holds a secret, so it is wiped once decoded.
///
/// # Errors
///
/// The stream failed, or the line is too long, cut short or not an answer; the
/// connection is of no further use.
pub fn read_terminal_answer(source: &mut impl BufRead) -> io::Result<Option<TerminalAnswer>> {
    let Some(line) = read_line(source, MAX_REQUEST_LENGTH, "terminal answer")? else {
        return Ok(None);
    };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        // serde_json names a line and a column and never echoes the input.
        invalid(format!(
            "(terminal answer): expected {{\"answer\":\"secret\",\"secret\":...}} | {{\"answer\":\"refused\"}} | received: {error}"
        ))
    })
}

fn decode_request(line: &[u8]) -> Result<IncomingRequest, ControlError> {
    let malformed = |error: serde_json::Error| {
        // serde_json names a line and a column and never echoes the input.
        ControlError::new(
            ErrorCode::Malformed,
            format!(
                "(control request): expected a JSON object with \"version\" and \"request\" | received: {error}"
            ),
        )
    };
    let head: RequestHead = wiped_json::from_slice(line).map_err(malformed)?;
    if head.version != Some(u64::from(PROTOCOL_VERSION)) {
        let received =
            head.version.map_or_else(|| "none".to_owned(), |version| version.to_string());
        return Err(ControlError::new(
            ErrorCode::UnsupportedVersion,
            format!(
                "(control protocol): expected version {PROTOCOL_VERSION} | received: {received}; the daemon and this program are from different chaveiro versions"
            ),
        ));
    }
    let request = wiped_json::from_slice(line).map_err(|error| match head.request {
        Some(name) if !KNOWN_REQUESTS.contains(&name.as_str()) => ControlError::new(
            ErrorCode::UnknownRequest,
            format!(
                "(control request): expected one of {} | received: {name:?}",
                KNOWN_REQUESTS.join(" | ")
            ),
        ),
        _ => malformed(error),
    })?;
    let terminal = head.terminal.unwrap_or(false);
    Ok(IncomingRequest {
        request,
        terminal,
        // The step is asked of a terminal, so a flag beside no terminal offers nothing.
        terminal_confirm: terminal && head.terminal_confirm.unwrap_or(false),
        vault: head.vault,
    })
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_true(value: &bool) -> bool {
    *value
}

/// What a request that may ask the user does when it does not say: it asks, as it did
/// before it could be told otherwise.
const fn is_asked_by_default() -> bool {
    true
}

/// Writes `response` as one line.
pub fn write_response(sink: &mut impl Write, response: &Response) -> io::Result<()> {
    write_line(sink, response)
}

/// Writes `event` as one line, on a connection that is watching.
pub fn write_event(sink: &mut impl Write, event: &Event) -> io::Result<()> {
    write_line(sink, event)
}

fn read_response<T: DeserializeOwned>(source: &mut impl BufRead) -> io::Result<Option<T>> {
    let Some(line) = read_line(source, MAX_RESPONSE_LENGTH, "control response")? else {
        return Ok(None);
    };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        invalid(format!(
            "(control response): expected a response this version knows | received: {error}"
        ))
    })
}

/// Why a call did not return a result.
#[derive(Debug)]
pub enum CallError {
    /// The connection failed, or the daemon sent something this version cannot read.
    Io(io::Error),
    /// The daemon closed the connection without answering.
    Closed,
    /// The daemon answered that it did not carry the request out.
    Refused(ControlError),
    /// No answer came within the request's [`AnswerWait`]: the daemon hangs. The
    /// connection is of no further use.
    NoAnswer {
        /// Where the daemon was reached, as [`AnswerDeadline::new`] was told.
        daemon: String,
        /// How long the client waited.
        waited: Duration,
    },
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Closed => f.write_str(
                "(control response): expected an answer | received: the daemon closed the connection",
            ),
            Self::Refused(error) => write!(f, "{error}"),
            Self::NoAnswer { daemon, waited } => write!(
                f,
                "(agent at {daemon}): expected an answer within {}s | received: none; if it \
                 hangs, `chaveiro stop --force` ends it",
                waited.as_secs_f32()
            ),
        }
    }
}

/// Bounds the wait of a [`Client`] for each answer by the request's [`AnswerWait`]: an
/// answer that is late is given up on by making the stream's I/O fail.
///
/// A timer thread runs for each bounded call. When the time is up it calls `interrupt`,
/// which must make the read or write in progress on the stream fail, and every later one:
/// a blocked read cannot be woken any other way on every system.
pub struct AnswerDeadline {
    daemon: String,
    interrupt: Arc<dyn Fn() + Send + Sync>,
    /// Caps every bounded wait, so that a test of the timeout takes a fraction of a second.
    #[cfg(test)]
    cap: Option<Duration>,
}

impl AnswerDeadline {
    /// A deadline for the connection to the daemon at `daemon`, named in the error, which
    /// `interrupt` ends.
    pub fn new(daemon: impl Into<String>, interrupt: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            daemon: daemon.into(),
            interrupt: Arc::new(interrupt),
            #[cfg(test)]
            cap: None,
        }
    }

    /// How long a call of `request` may wait; `None` for no bound.
    fn wait_for(&self, request: &Request) -> Option<Duration> {
        let AnswerWait::Within(wait) = request.answer_wait() else { return None };
        #[cfg(test)]
        let wait = self.cap.map_or(wait, |cap| wait.min(cap));
        Some(wait)
    }
}

impl fmt::Debug for AnswerDeadline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerDeadline").field("daemon", &self.daemon).finish_non_exhaustive()
    }
}

/// Where an [`AnswerClock`] stands. The timer thread and the call each change it under
/// the lock, so exactly one of them decides how the call ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClockState {
    Running,
    Stopped,
    RanOut,
}

/// The timer of one bounded call.
struct AnswerClock {
    state: Arc<Mutex<ClockState>>,
    /// Dropped to wake the timer thread, which then ends without interrupting.
    _wake: mpsc::Sender<()>,
}

impl AnswerClock {
    /// Starts a thread that calls `interrupt` once `wait` has passed, unless the clock is
    /// stopped or dropped first.
    fn start(wait: Duration, interrupt: Arc<dyn Fn() + Send + Sync>) -> io::Result<Self> {
        let state = Arc::new(Mutex::new(ClockState::Running));
        let (wake, woken) = mpsc::channel::<()>();
        let timer_state = Arc::clone(&state);
        thread::Builder::new().name("answer-deadline".to_owned()).spawn(move || {
            if woken.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                return;
            }
            let mut state = timer_state.lock().unwrap_or_else(PoisonError::into_inner);
            if *state == ClockState::Running {
                *state = ClockState::RanOut;
                drop(state);
                interrupt();
            }
        })?;
        Ok(Self { state, _wake: wake })
    }

    /// Stops the clock. Returns whether it ran out first, in which case the stream was
    /// interrupted, whatever the call got.
    fn stop(self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ran_out = *state == ClockState::RanOut;
        *state = ClockState::Stopped;
        ran_out
    }
}

impl std::error::Error for CallError {}

impl From<io::Error> for CallError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Says, without reading or blocking, whether a read of the stream would return at once:
/// bytes are waiting, or the peer hung up. [`Client::call_answering`] needs it to notice a
/// daemon that stopped waiting for an answer.
pub type InputPending<'a, S> = &'a (dyn Fn(&S) -> bool + Sync);

/// Says whether the daemon stopped waiting for the answer to the open question. See
/// [`Client::call_answering`]. Callable from any thread.
pub type DaemonGaveUp<'a> = &'a (dyn Fn() -> bool + Sync);

/// The client side of a control connection.
#[derive(Debug)]
pub struct Client<S: Read + Write> {
    stream: WipingBufReader<S>,
    deadline: Option<AnswerDeadline>,
    /// The vault each request names, see [`Client::name_vault`].
    vault: Option<String>,
}

impl<S: Read + Write> Client<S> {
    /// Speaks the protocol over `stream`, waiting for each answer as long as it takes.
    pub fn new(stream: S) -> Self {
        Self { stream: WipingBufReader::new(stream), deadline: None, vault: None }
    }

    /// Speaks the protocol over `stream`, giving up on an answer that takes longer than
    /// its request's [`AnswerWait`]: see [`AnswerDeadline`].
    pub fn with_answer_deadline(stream: S, deadline: AnswerDeadline) -> Self {
        Self { stream: WipingBufReader::new(stream), deadline: Some(deadline), vault: None }
    }

    /// Names `vault` in every request sent from now on, or none with `None`. A daemon
    /// reads the name only when it lists [`capability::VAULT_NAMES`], and only for vault
    /// requests; one older than that answers for its one vault, so the caller checks
    /// first.
    pub fn name_vault(&mut self, vault: Option<String>) {
        self.vault = vault;
    }

    /// The vault [`Client::name_vault`] named.
    #[must_use]
    pub fn named_vault(&self) -> Option<&str> {
        self.vault.as_deref()
    }

    /// The stream, to look at while no request is in progress.
    pub const fn get_ref(&self) -> &S {
        self.stream.get_ref()
    }

    /// Ends the conversation and gives the stream back.
    pub fn into_inner(self) -> S {
        self.stream.into_inner()
    }

    /// Runs `exchange`, the sending of `request` and the reading of its answer, within
    /// the request's [`AnswerWait`] when the client has a deadline.
    fn within_deadline<T>(
        &mut self,
        request: &Request,
        exchange: impl FnOnce(&mut Self) -> Result<T, CallError>,
    ) -> Result<T, CallError> {
        let Some((daemon, wait, clock)) = self.deadline.as_ref().and_then(|deadline| {
            let wait = deadline.wait_for(request)?;
            let clock = AnswerClock::start(wait, Arc::clone(&deadline.interrupt));
            Some((deadline.daemon.clone(), wait, clock))
        }) else {
            return exchange(self);
        };
        let clock = clock?;
        let result = exchange(self);
        // Late is late, even when the answer slipped in as the clock ran out: the stream
        // was interrupted either way.
        if clock.stop() {
            return Err(CallError::NoAnswer { daemon, waited: wait });
        }
        result
    }

    /// Writes the line of `request`, naming the vault this client names. `terminal` offers
    /// to ask the user in this client's terminal, the [`TerminalAsk::confirm_word`] step
    /// included: a client that offers it must honor that word.
    fn send(&mut self, request: &Request, terminal: bool) -> io::Result<()> {
        write_line(
            self.stream.get_mut(),
            &OutgoingRequest {
                version: PROTOCOL_VERSION,
                terminal,
                terminal_confirm: terminal,
                vault: self.vault.as_deref(),
                request,
            },
        )
    }

    /// Sends `request` and waits for its answer.
    ///
    /// # Errors
    ///
    /// [`CallError::Refused`] when the daemon answers with an error, so a returned
    /// [`Response`] is never [`Response::Error`]. [`CallError::NoAnswer`] when the client
    /// has an [`AnswerDeadline`] and the answer is late.
    pub fn call(&mut self, request: &Request) -> Result<Response, CallError> {
        self.within_deadline(request, |client| {
            client.send(request, false)?;
            refused_as_error(read_response(&mut client.stream)?)
        })
    }

    /// Like [`Client::call`], offering the daemon to ask the user in this client's
    /// terminal: `answer` is called with each [`TerminalAsk`] and its reply sent back.
    ///
    /// `answer` also gets a [`DaemonGaveUp`] check, built on `input_pending`, which turns
    /// true once the daemon sent something or hung up while the question is open. The
    /// daemon sends nothing while it waits for an answer, so that means it stopped waiting
    /// (it timed out, or the request was cancelled) and the question should be abandoned.
    ///
    /// # Errors
    ///
    /// As [`Client::call`].
    pub fn call_answering(
        &mut self,
        request: &Request,
        input_pending: InputPending<'_, S>,
        answer: &mut dyn FnMut(&TerminalAsk, DaemonGaveUp<'_>) -> TerminalAnswer,
    ) -> Result<Response, CallError>
    where
        S: Sync,
    {
        self.within_deadline(request, |client| {
            // `answer` gets every ask whole, so it can honor the confirm word.
            client.send(request, true)?;
            loop {
                let Some(line) =
                    read_line(&mut client.stream, MAX_RESPONSE_LENGTH, "control response")?
                else {
                    return Err(CallError::Closed);
                };
                match decode_daemon_line(&line)? {
                    DaemonLine::Ask(ask) => {
                        let stream = &client.stream;
                        let gave_up =
                            || !stream.buffer().is_empty() || input_pending(stream.get_ref());
                        let reply = answer(&ask, &gave_up);
                        // A daemon that gave up waiting has sent its response and closed
                        // the connection; the write then fails and the read below finds
                        // the response all the same.
                        let _ = write_line(client.stream.get_mut(), &reply);
                    }
                    DaemonLine::Response(response) => return refused_as_error(Some(response)),
                }
            }
        })
    }

    /// Turns the connection into a subscription to the daemon's events.
    ///
    /// # Errors
    ///
    /// As [`Client::call`]: [`ErrorCode::UnknownRequest`] from a daemon older than events,
    /// and an [`io::ErrorKind::InvalidData`] error when the answer is not
    /// [`Response::Watching`].
    pub fn watch(mut self) -> Result<Watch<S>, CallError> {
        match self.call(&Request::Watch)? {
            Response::Watching { window } => Ok(Watch { stream: self.stream, window }),
            other => Err(CallError::Io(invalid(format!(
                "(watch): expected the answer \"watching\" | received: {other:?}"
            )))),
        }
    }
}

/// A connection that receives the daemon's events. See [Events](self#events).
#[derive(Debug)]
pub struct Watch<S: Read + Write> {
    stream: WipingBufReader<S>,
    window: bool,
}

impl<S: Read + Write> Watch<S> {
    /// Whether the daemon took this client for its own window. See
    /// [`Response::Watching`].
    #[must_use]
    pub const fn is_window(&self) -> bool {
        self.window
    }

    /// Waits for the next event. `Ok(None)` when the daemon closed the connection: it is
    /// ending, or it dropped a subscriber that fell behind.
    ///
    /// # Errors
    ///
    /// The connection failed, or a line is not an event of any version.
    pub fn next_event(&mut self) -> io::Result<Option<Event>> {
        let Some(line) = read_line(&mut self.stream, MAX_RESPONSE_LENGTH, "control event")? else {
            return Ok(None);
        };
        wiped_json::from_slice(&line).map(Some).map_err(|error| {
            invalid(format!("(control event): expected {{\"event\":...}} | received: {error}"))
        })
    }
}

fn refused_as_error(response: Option<Response>) -> Result<Response, CallError> {
    match response {
        Some(Response::Error(error)) => Err(CallError::Refused(error)),
        Some(response) => Ok(response),
        None => Err(CallError::Closed),
    }
}

/// A line from the daemon to a client that offered its terminal.
enum DaemonLine {
    Ask(TerminalAsk),
    Response(Response),
}

/// Tells an ask from a response by its `ask` field, which no response has.
#[derive(Deserialize)]
struct DaemonLineHead {
    ask: Option<IgnoredAny>,
}

fn decode_daemon_line(line: &[u8]) -> io::Result<DaemonLine> {
    let unreadable = |error: serde_json::Error| {
        invalid(format!(
            "(control response): expected a response or an ask this version knows | received: {error}"
        ))
    };
    let head: DaemonLineHead = wiped_json::from_slice(line).map_err(unreadable)?;
    if head.ask.is_some() {
        wiped_json::from_slice(line).map(DaemonLine::Ask).map_err(unreadable)
    } else {
        wiped_json::from_slice(line).map(DaemonLine::Response).map_err(unreadable)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome};

    use super::*;

    #[test]
    fn a_single_sign_on_reason_names_the_command_to_run() {
        for (argument, command) in [
            (None, "chaveiro vault login --sso"),
            (Some("acme"), "chaveiro vault login --sso acme"),
            (Some("<identifier>"), "chaveiro vault login --sso <identifier>"),
        ] {
            let reason = sso_required_reason(argument);
            assert_eq!(sso_login_command(Some(&reason)).as_deref(), Some(command));
        }
        for reason in [None, Some("cancelled"), Some("sso-requirement")] {
            assert_eq!(sso_login_command(reason), None, "(reason): received: {reason:?}");
        }
    }

    fn every_request() -> Vec<Request> {
        vec![
            Request::VaultLoginSso { organization: None, accept_kdf_change: false },
            Request::Status,
            Request::SshKeys,
            Request::SshLock { key: None },
            Request::SshLock { key: Some("work".into()) },
            Request::SshUnlock { key: "work".into(), keep_for: None },
            Request::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) },
            Request::SshSetPolicy { key: "work".into(), policy: sample_key().policy },
            Request::SshTpmCreate { name: "work".into(), pin: false },
            Request::SshTpmCreate { name: "work".into(), pin: true },
            Request::SshTpmDelete { name: "work".into() },
            Request::BrowserChallenge,
            Request::BrowserPair { proof: sample_browser_proof(), profile: "Firefox".into() },
            Request::BrowserLogins {
                proof: sample_browser_proof(),
                page: "https://example.com/login".into(),
            },
            Request::BrowserFill {
                proof: sample_browser_proof(),
                page: "https://example.com/login".into(),
                item: "item-2".into(),
            },
            Request::BrowserProfiles,
            Request::BrowserRevoke { profile: "Firefox".into() },
            Request::SshAdd {
                name: "work".into(),
                path: "~/.ssh/id_ed25519".into(),
                gate: None,
                retain: None,
                origins: Vec::new(),
                allow_unencrypted: false,
            },
            Request::SshAdd {
                name: "ci".into(),
                path: "/srv/ci".into(),
                gate: Some("none".into()),
                retain: Some("session".into()),
                origins: vec!["local".into()],
                allow_unencrypted: true,
            },
            Request::SshEnclaveCreate { name: "work".into(), access: SshEnclaveAccess::Presence },
            Request::SshEnclaveCreate { name: "work".into(), access: SshEnclaveAccess::Biometry },
            Request::Reload,
            Request::Settings,
            Request::SettingsSet {
                settings: vec![
                    SettingEdit {
                        setting: "vaults.work.lock_after".into(),
                        value: Some(SettingValue::Text("5m".into())),
                    },
                    SettingEdit {
                        setting: "window.tray".into(),
                        value: Some(SettingValue::Flag(false)),
                    },
                    SettingEdit { setting: "agent.language".into(), value: None },
                ],
            },
            Request::AuditTail { limit: 20 },
            Request::AuditVerify,
            Request::VaultStatus,
            Request::VaultUnlock,
            Request::VaultLock,
            Request::VaultLogin { email: None, accept_kdf_change: false },
            Request::VaultLogin { email: Some("ana@example.com".into()), accept_kdf_change: true },
            api_key_login(false),
            api_key_login(true),
            Request::VaultLogout,
            Request::VaultSync,
            Request::VaultQuickUnlockStatus,
            Request::VaultQuickUnlockEnable,
            Request::VaultQuickUnlockDisable,
            Request::VaultItems { search: None, prompt: true },
            Request::VaultItems { search: Some("git".into()), prompt: true },
            Request::VaultItems { search: None, prompt: false },
            Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt: true },
            Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt: false },
            Request::VaultCredential {
                query: VaultCredentialQuery {
                    protocol: "https".into(),
                    host: "github.com".into(),
                    path: None,
                    username: Some("ana".into()),
                },
            },
            Request::VaultRun {
                program: "/usr/bin/gh".into(),
                fields: vec![VaultRunField {
                    item: "GitHub".into(),
                    field: "password".into(),
                    variable: "GH_TOKEN".into(),
                }],
            },
            Request::VaultCreateLogin { login: sample_login() },
            Request::VaultCreateLogin {
                login: VaultLogin { name: "Bare".into(), ..VaultLogin::default() },
            },
            Request::VaultEditLogin { item: "GitHub".into(), changes: sample_changes() },
            Request::VaultEditLogin {
                item: "GitHub".into(),
                changes: VaultLoginChanges::default(),
            },
            Request::VaultTrash { item: "GitHub".into() },
            Request::VaultCreateSshKey { key: generated_ssh_key() },
            Request::VaultCreateSshKey { key: imported_ssh_key() },
            Request::VaultEditSshKey { item: "laptop".into(), changes: sample_ssh_key_changes() },
            Request::VaultCreateNote { note: sample_note() },
            Request::VaultEditNote { item: "Wifi".into(), changes: VaultNoteChanges::default() },
            Request::VaultCreateCard { card: sample_card() },
            Request::VaultEditCard { item: "Visa".into(), changes: sample_card_changes() },
            Request::VaultCreateIdentity { identity: sample_identity() },
            Request::VaultEditIdentity { item: "Ana".into(), changes: sample_identity_changes() },
            Request::VaultRestore { item: "GitHub".into() },
            Request::VaultTrashed { search: None, prompt: true },
            Request::VaultTrashed { search: Some("git".into()), prompt: false },
            Request::VaultSearch { search: "git".into(), prompt: true },
            Request::VaultGeneratePassword { rules: PasswordRules::default() },
            Request::VaultKeepassCreate { path: "/home/ana/vault.kdbx".into(), key_file: None },
            Request::VaultSetup {
                source: NewVaultSource::Bitwarden {
                    server: "https://vault.example.com".into(),
                    email: None,
                },
            },
            Request::VaultSetup {
                source: NewVaultSource::Keepass { path: "~/vault.kdbx".into(), key_file: None },
            },
            Request::VaultKeepassCreate {
                path: "/home/ana/vault.kdbx".into(),
                key_file: Some("/home/ana/vault.keyx".into()),
            },
            Request::VaultKeepassChangeKey {
                key_file: None,
                remove_key_file: false,
                keep_password: false,
            },
            Request::VaultKeepassChangeKey {
                key_file: Some("/home/ana/vault.keyx".into()),
                remove_key_file: false,
                keep_password: true,
            },
            Request::VaultKeepassChangeKey {
                key_file: None,
                remove_key_file: true,
                keep_password: false,
            },
            Request::VaultExport {
                file: "/home/ana/export.json".into(),
                format: VaultExportFormat::BitwardenJson,
                unencrypted: true,
            },
            Request::VaultImport {
                file: "/home/ana/logins.csv".into(),
                format: VaultImportFormat::Csv,
                columns: vec![VaultImportColumn { field: "name".into(), header: "Title".into() }],
                duplicates: false,
                dry_run: true,
                prompt: false,
            },
            Request::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: None,
                picks: Vec::new(),
            },
            Request::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: Some("GitHub".into()),
                picks: vec![VaultMergePick {
                    field: "password".into(),
                    keep: VaultMergeKeep::Both,
                }],
            },
            Request::VaultMergePreview {
                item: "GitHub".into(),
                to: "work".into(),
                into: "GitHub".into(),
            },
            Request::VaultFolders { prompt: true },
            Request::VaultFolders { prompt: false },
            Request::VaultCollections { prompt: true },
            Request::VaultCollections { prompt: false },
            Request::VaultCreateInCollections {
                organization: "Acme".into(),
                collections: vec!["Shared".into()],
                item: VaultNewItem::Login(sample_login()),
            },
            Request::VaultFolderCreate { name: "Bank".into(), parent: None },
            Request::VaultFolderCreate { name: "Bank".into(), parent: Some("Work".into()) },
            Request::VaultFolderRename { folder: "Work/Bank".into(), name: "Money".into() },
            Request::VaultFolderMove { folder: "Work/Bank".into(), parent: None },
            Request::VaultFolderMove { folder: "Bank".into(), parent: Some("Work".into()) },
            Request::VaultFolderRemove { folder: "Work/Bank".into() },
            Request::VaultFolderRestore { folder: "Bank".into() },
            Request::VaultApproveSource,
            Request::VaultTrashEmpty,
            Request::VaultDelete { item: "GitHub".into() },
            Request::VaultHistory { item: "GitHub".into(), prompt: true },
            Request::VaultHistory { item: "GitHub".into(), prompt: false },
            Request::VaultHistoryPassword { item: "GitHub".into(), number: 2, prompt: true },
            Request::VaultHistoryPassword { item: "GitHub".into(), number: 1, prompt: false },
            Request::VaultAttachmentGet {
                item: "GitHub".into(),
                attachment: "codes.txt".into(),
                prompt: true,
            },
            Request::VaultAttachmentGet {
                item: "GitHub".into(),
                attachment: "codes.txt".into(),
                prompt: false,
            },
            Request::VaultHistoryRestore { item: "GitHub".into(), number: 2 },
            Request::VaultHistoryRemove { item: "GitHub".into(), number: Some(1) },
            Request::VaultHistoryRemove { item: "GitHub".into(), number: None },
            Request::VaultKeepassSettings { prompt: true },
            Request::VaultKeepassSettings { prompt: false },
            Request::VaultKeepassSettingsSet { changes: KeepassSettingsChanges::default() },
            Request::VaultKeepassSettingsSet { changes: sample_settings_changes() },
            Request::Stop,
            Request::Watch,
            Request::OpenWindow,
            Request::ReplaceWindow,
        ]
    }

    #[test]
    fn a_move_and_its_answer_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: None,
                picks: Vec::new()
            }),
            "{\"version\":1,\"request\":\"vault-move\",\"item\":\"GitHub\",\"to\":\"work\"}\n"
        );
        assert_eq!(
            Request::VaultMove {
                item: String::new(),
                to: String::new(),
                into: None,
                picks: Vec::new()
            }
            .answer_wait(),
            AnswerWait::OnPerson,
            "(move): expected a wait on the person, as for the other writes"
        );
        let moved = Response::VaultMoved(VaultMoved {
            item: "GitHub".into(),
            from: "home".into(),
            from_id: "a1".into(),
            to: "work".into(),
            to_id: "b2".into(),
            deleted_for_good: false,
            sync_problem: None,
            sync_problem_vaults: Vec::new(),
            merged: false,
        });
        let mut line = Vec::new();
        write_response(&mut line, &moved).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-moved\",\"item\":\"GitHub\",\"from\":\"home\",\"from_id\":\"a1\",\
             \"to\":\"work\",\"to_id\":\"b2\"}\n"
        );
    }

    #[test]
    fn a_merge_and_its_preview_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: Some("GitHub (work)".into()),
                picks: vec![
                    VaultMergePick { field: "password".into(), keep: VaultMergeKeep::Source },
                    VaultMergePick { field: "field:pin".into(), keep: VaultMergeKeep::Both },
                ],
            }),
            "{\"version\":1,\"request\":\"vault-move\",\"item\":\"GitHub\",\"to\":\"work\",\
             \"into\":\"GitHub (work)\",\"picks\":[{\"field\":\"password\",\"keep\":\"source\"},\
             {\"field\":\"field:pin\",\"keep\":\"both\"}]}\n"
        );
        assert_eq!(
            request_line(&Request::VaultMergePreview {
                item: "GitHub".into(),
                to: "work".into(),
                into: "GitHub (work)".into()
            }),
            "{\"version\":1,\"request\":\"vault-merge-preview\",\"item\":\"GitHub\",\
             \"to\":\"work\",\"into\":\"GitHub (work)\"}\n"
        );
        // A request from before the merge reads as a move to a new item.
        assert_eq!(
            serde_json::from_str::<Request>(
                r#"{"request":"vault-move","item":"GitHub","to":"work"}"#
            )
            .unwrap(),
            Request::VaultMove {
                item: "GitHub".into(),
                to: "work".into(),
                into: None,
                picks: Vec::new()
            }
        );
        let preview = Response::VaultMergePreview(VaultMergePreview {
            item: "GitHub".into(),
            into: "GitHub (work)".into(),
            into_id: "b2".into(),
            fields: vec![
                VaultMergeField {
                    field: "password".into(),
                    in_source: true,
                    in_target: true,
                    same: false,
                },
                VaultMergeField {
                    field: "uri:2".into(),
                    in_source: true,
                    in_target: false,
                    same: false,
                },
            ],
        });
        let mut line = Vec::new();
        write_response(&mut line, &preview).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-merge-preview\",\"item\":\"GitHub\",\"into\":\"GitHub (work)\",\
             \"into_id\":\"b2\",\"fields\":[{\"field\":\"password\",\"in_source\":true,\
             \"in_target\":true,\"same\":false},{\"field\":\"uri:2\",\"in_source\":true,\
             \"in_target\":false,\"same\":false}]}\n"
        );
        let merged = VaultMoved {
            item: "GitHub".into(),
            from: "home".into(),
            from_id: "a1".into(),
            to: "work".into(),
            to_id: "b2".into(),
            deleted_for_good: false,
            sync_problem: Some("offline".into()),
            sync_problem_vaults: vec!["home".into()],
            merged: true,
        };
        assert!(
            serde_json::to_string(&merged).unwrap().ends_with(
                "\"sync_problem\":\"offline\",\"sync_problem_vaults\":[\"home\"],\"merged\":true}"
            ),
            "(merged answer): expected the vault to sync and the merged mark on the wire"
        );
    }

    #[test]
    fn only_a_field_both_items_hold_with_different_values_conflicts() {
        let field = |in_source, in_target, same| VaultMergeField {
            field: "password".into(),
            in_source,
            in_target,
            same,
        };
        assert!(field(true, true, false).conflicts(), "(both, differing): expected a conflict");
        assert!(!field(true, true, true).conflicts(), "(both, equal): expected none");
        assert!(!field(true, false, false).conflicts(), "(source only): expected none");
        assert!(!field(false, true, false).conflicts(), "(target only): expected none");
    }

    #[test]
    fn folder_requests_and_their_answers_have_a_stable_wire_form() {
        let line = |response: &Response| {
            let mut line = Vec::new();
            write_response(&mut line, response).unwrap();
            String::from_utf8(line).unwrap()
        };
        assert_eq!(
            request_line(&Request::VaultFolderRename {
                folder: "Work/Bank".into(),
                name: "Money".into()
            }),
            "{\"version\":1,\"request\":\"vault-folder-rename\",\"folder\":\"Work/Bank\",\
             \"name\":\"Money\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultFolderMove { folder: "Bank".into(), parent: None }),
            "{\"version\":1,\"request\":\"vault-folder-move\",\"folder\":\"Bank\"}\n",
            "(move to the top level): expected no parent on the wire"
        );
        assert_eq!(
            request_line(&Request::VaultFolders { prompt: true }),
            "{\"version\":1,\"request\":\"vault-folders\"}\n",
            "(a list that asks): expected the default left off, as for the item lists"
        );
        assert_eq!(
            line(&Response::VaultFolders {
                folders: vec![
                    VaultFolder { path: "Work".into(), items: 3, trashed: false },
                    VaultFolder { path: "Old".into(), items: 0, trashed: true },
                ]
            }),
            "{\"response\":\"vault-folders\",\"folders\":[{\"path\":\"Work\",\"items\":3},\
             {\"path\":\"Old\",\"items\":0,\"trashed\":true}]}\n"
        );
        assert_eq!(
            line(&Response::VaultFolderWritten(VaultFolderWritten {
                folder: "Work/Bank".into(),
                now_at: None,
                items: 2,
                deleted_for_good: true,
                items_kept: false,
                sync_problem: None,
            })),
            "{\"response\":\"vault-folder-written\",\"folder\":\"Work/Bank\",\"items\":2,\
             \"deleted_for_good\":true}\n"
        );
    }

    #[test]
    fn emptying_the_trash_and_its_answer_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultTrashEmpty),
            "{\"version\":1,\"request\":\"vault-trash-empty\"}\n"
        );
        assert_eq!(
            Request::VaultTrashEmpty.answer_wait(),
            AnswerWait::OnPerson,
            "(empty the trash): expected a wait on the person, as for the other writes"
        );
        let mut line = Vec::new();
        write_response(
            &mut line,
            &Response::VaultTrashEmptied(VaultTrashEmptied {
                items: 4,
                folders: 1,
                sync_problem: None,
                left: 0,
            }),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-trash-emptied\",\"items\":4,\"folders\":1}\n"
        );
    }

    #[test]
    fn settings_requests_and_their_answers_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultKeepassSettings { prompt: true }),
            "{\"version\":1,\"request\":\"vault-keepass-settings\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultKeepassSettings { prompt: false }),
            "{\"version\":1,\"request\":\"vault-keepass-settings\",\"prompt\":false}\n"
        );
        assert_eq!(
            request_line(&Request::VaultKeepassSettingsSet {
                changes: KeepassSettingsChanges {
                    kdf_defaults: true,
                    recycle_bin_group: Some("Archive/Bin".into()),
                    history_max_size: Some(-1),
                    ..KeepassSettingsChanges::default()
                },
            }),
            "{\"version\":1,\"request\":\"vault-keepass-settings-set\",\"changes\":\
             {\"kdf_defaults\":true,\"recycle_bin_group\":\"Archive/Bin\",\
             \"history_max_size\":-1}}\n"
        );
        // A client older than a field leaves it out: the setting stays as it is.
        let read: Request = serde_json::from_str(
            "{\"version\":1,\"request\":\"vault-keepass-settings-set\",\"changes\":{}}",
        )
        .unwrap();
        assert_eq!(
            read,
            Request::VaultKeepassSettingsSet { changes: KeepassSettingsChanges::default() }
        );
        let mut line = Vec::new();
        write_response(
            &mut line,
            &Response::VaultKeepassSettingsChanged(KeepassSettingsChanged {
                changed: vec!["name".into()],
                settings: KeepassSettings {
                    kdf_memory_kib: None,
                    kdf_iterations: None,
                    kdf_parallelism: None,
                    kdf_rounds: Some(100_000),
                    recycle_bin_group: None,
                    kdf: "aes-kdf".into(),
                    ..sample_keepass_settings()
                },
                prunes_history: false,
                sync_problem: None,
            }),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-keepass-settings-changed\",\"changed\":[\"name\"],\
             \"settings\":{\"path\":\"/home/ana/vault.kdbx\",\"format\":\"KDBX 4.0\",\
             \"name\":\"Home\",\"description\":\"\",\"cipher\":\"aes256\",\
             \"compression\":\"gzip\",\"key_derivation\":\"Argon2id, 64 MiB, 10 iterations, \
             parallelism 2\",\"kdf\":\"aes-kdf\",\"kdf_rounds\":100000,\"recycle_bin\":true,\
             \"history_max_items\":10,\"history_max_size\":6291456}}\n"
        );
    }

    #[test]
    fn history_requests_and_their_answers_have_a_stable_wire_form() {
        let line = |response: &Response| {
            let mut line = Vec::new();
            write_response(&mut line, response).unwrap();
            String::from_utf8(line).unwrap()
        };
        assert_eq!(
            request_line(&Request::VaultHistory { item: "GitHub".into(), prompt: false }),
            "{\"version\":1,\"request\":\"vault-history\",\"item\":\"GitHub\",\"prompt\":false}\n"
        );
        assert_eq!(
            request_line(&Request::VaultHistoryRestore { item: "GitHub".into(), number: 2 }),
            "{\"version\":1,\"request\":\"vault-history-restore\",\"item\":\"GitHub\",\
             \"number\":2}\n"
        );
        assert_eq!(
            request_line(&Request::VaultHistoryRemove { item: "GitHub".into(), number: None }),
            "{\"version\":1,\"request\":\"vault-history-remove\",\"item\":\"GitHub\"}\n"
        );
        assert_eq!(
            line(&Response::VaultHistory(VaultHistory {
                id: "0a0a".into(),
                item: "GitHub".into(),
                versions: vec![VaultHistoryVersion {
                    number: 1,
                    saved: Some("2026-12-01T10:00:00.000Z".into()),
                    differs: vec![
                        VaultHistoryField::Password,
                        VaultHistoryField::Custom { name: "Pin".into() },
                    ],
                }],
            })),
            "{\"response\":\"vault-history\",\"id\":\"0a0a\",\"item\":\"GitHub\",\"versions\":[{\
             \"number\":1,\"saved\":\"2026-12-01T10:00:00.000Z\",\"differs\":[{\"field\":\"password\"},{\
             \"field\":\"custom\",\"name\":\"Pin\"}]}]}\n"
        );
        assert_eq!(
            line(&Response::VaultHistoryWritten(VaultHistoryWritten {
                item: "GitHub".into(),
                number: None,
                removed: 2,
                versions: 0,
                sync_problem: None,
            })),
            "{\"response\":\"vault-history-written\",\"item\":\"GitHub\",\"removed\":2,\
             \"versions\":0}\n"
        );
        // A field a newer daemon names reads as something else, not as a failure.
        assert_eq!(
            serde_json::from_str::<VaultHistoryField>(r#"{"field":"a-newer-part"}"#).unwrap(),
            VaultHistoryField::Other
        );
        // A prompt is the default, so a client that leaves it out gets the dialog.
        assert_eq!(
            serde_json::from_str::<Request>(r#"{"request":"vault-history","item":"a"}"#).unwrap(),
            Request::VaultHistory { item: "a".into(), prompt: true }
        );
    }

    #[test]
    fn window_answers_have_a_stable_wire_form() {
        let line = |response: &Response| {
            let mut line = Vec::new();
            write_response(&mut line, response).unwrap();
            String::from_utf8(line).unwrap()
        };
        assert_eq!(
            request_line(&Request::OpenWindow),
            "{\"version\":1,\"request\":\"open-window\"}\n"
        );
        assert_eq!(
            line(&Response::WindowOpened { already: false }),
            "{\"response\":\"window-opened\"}\n"
        );
        assert_eq!(
            line(&Response::WindowOpened { already: true }),
            "{\"response\":\"window-opened\",\"already\":true}\n"
        );
        assert_eq!(
            request_line(&Request::ReplaceWindow),
            "{\"version\":1,\"request\":\"replace-window\"}\n"
        );
        assert_eq!(line(&Response::WindowReplaced), "{\"response\":\"window-replaced\"}\n");
        assert_eq!(line(&Response::Watching { window: false }), "{\"response\":\"watching\"}\n");
        assert_eq!(
            line(&Response::Watching { window: true }),
            "{\"response\":\"watching\",\"window\":true}\n"
        );
    }

    #[test]
    fn events_have_a_stable_wire_form_and_unknown_ones_read_as_other() {
        let line = |event: &Event| {
            let mut line = Vec::new();
            write_event(&mut line, event).unwrap();
            String::from_utf8(line).unwrap()
        };
        assert_eq!(
            line(&Event::Vault { change: VaultChange::SyncFailed, vault: None }),
            "{\"event\":\"vault\",\"change\":\"sync-failed\"}\n"
        );
        assert_eq!(
            line(&Event::Vault { change: VaultChange::Locked, vault: Some("work".into()) }),
            "{\"event\":\"vault\",\"change\":\"locked\",\"vault\":\"work\"}\n",
            "(event of a named vault): expected the name beside the change"
        );
        assert_eq!(line(&Event::SshKeys), "{\"event\":\"ssh-keys\"}\n");
        assert_eq!(line(&Event::Reloaded), "{\"event\":\"reloaded\"}\n");
        assert_eq!(line(&Event::Stopping), "{\"event\":\"stopping\"}\n");
        assert_eq!(line(&Event::Raise), "{\"event\":\"raise\"}\n");
        assert_eq!(line(&Event::Audit), "{\"event\":\"audit\"}\n");
        let newer: Event = serde_json::from_str("{\"event\":\"window-moved\",\"x\":3}").unwrap();
        assert_eq!(newer, Event::Other);
        let newer_change: Event =
            serde_json::from_str("{\"event\":\"vault\",\"change\":\"renamed\"}").unwrap();
        assert_eq!(newer_change, Event::Vault { change: VaultChange::Other, vault: None });
    }

    #[test]
    fn an_audit_event_reads_back_and_a_newer_one_with_fields_still_reads_as_audit() {
        let plain: Event = serde_json::from_str("{\"event\":\"audit\"}").unwrap();
        assert_eq!(plain, Event::Audit);
        // A daemon that one day says how many records is still understood.
        let with_count: Event =
            serde_json::from_str("{\"event\":\"audit\",\"records\":3}").unwrap();
        assert_eq!(with_count, Event::Audit, "(audit event with an unknown field): expected audit");
    }

    #[test]
    fn a_watch_reads_events_until_the_daemon_hangs_up() {
        let mut daemon_side = Vec::new();
        write_response(&mut daemon_side, &Response::Watching { window: false }).unwrap();
        let locked = Event::Vault { change: VaultChange::Locked, vault: None };
        write_event(&mut daemon_side, &locked).unwrap();
        write_event(&mut daemon_side, &Event::SshKeys).unwrap();
        let mut watch = Client::new(ScriptedDaemon::sending(daemon_side)).watch().unwrap();
        assert!(!watch.is_window());
        assert_eq!(watch.next_event().unwrap(), Some(locked));
        assert_eq!(watch.next_event().unwrap(), Some(Event::SshKeys));
        assert_eq!(watch.next_event().unwrap(), None, "(end of the connection)");
        assert_eq!(watch.stream.into_inner().received, request_line(&Request::Watch).into_bytes());
    }

    #[test]
    fn a_watch_refused_by_an_older_daemon_is_its_error() {
        let mut daemon_side = Vec::new();
        let unknown = ControlError::new(ErrorCode::UnknownRequest, "no watch here");
        write_response(&mut daemon_side, &Response::Error(unknown.clone())).unwrap();
        let refused = Client::new(ScriptedDaemon::sending(daemon_side)).watch().map(|_| ());
        assert!(
            matches!(&refused, Err(CallError::Refused(error)) if *error == unknown),
            "received: {refused:?}"
        );

        let mut daemon_side = Vec::new();
        write_response(&mut daemon_side, &Response::Stopping).unwrap();
        let Err(CallError::Io(odd)) = Client::new(ScriptedDaemon::sending(daemon_side)).watch()
        else {
            panic!("(watch answered stopping): expected an io error");
        };
        assert!(odd.to_string().contains("expected the answer \"watching\""), "received: {odd}");
    }

    #[test]
    fn item_requests_have_a_stable_wire_form() {
        assert_eq!(
            request_line(&Request::VaultItems { search: None, prompt: true }),
            "{\"version\":1,\"request\":\"vault-items\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultItems { search: Some("git".into()), prompt: true }),
            "{\"version\":1,\"request\":\"vault-items\",\"search\":\"git\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultItems { search: None, prompt: false }),
            "{\"version\":1,\"request\":\"vault-items\",\"prompt\":false}\n"
        );
        assert_eq!(
            request_line(&Request::VaultSearch { search: "pin 90".into(), prompt: true }),
            "{\"version\":1,\"request\":\"vault-search\",\"search\":\"pin 90\"}\n"
        );
        // A client older than the field asks, as it always did.
        let older = decode_request(b"{\"version\":1,\"request\":\"vault-items\"}").unwrap();
        assert_eq!(older.request, Request::VaultItems { search: None, prompt: true });
        let get =
            |prompt| Request::VaultGet { item: "GitHub".into(), field: "totp".into(), prompt };
        assert_eq!(
            request_line(&get(true)),
            "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"totp\"}\n"
        );
        assert_eq!(
            request_line(&get(false)),
            "{\"version\":1,\"request\":\"vault-get\",\"item\":\"GitHub\",\"field\":\"totp\",\"prompt\":false}\n"
        );
    }

    fn sample_item() -> VaultItem {
        VaultItem {
            id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            name: "GitHub".into(),
            item_type: VaultItemType::Login,
            subtitle: Some("ana".into()),
            uris: vec!["https://github.com".into()],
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
        }
    }

    #[test]
    fn the_reprompt_flag_is_absent_unless_set_and_an_older_listing_has_none() {
        let older: VaultItem =
            serde_json::from_str(r#"{"id":"1","name":"a","type":"login"}"#).unwrap();
        assert!(!older.reprompt, "(older agent): expected no re-prompt");
        let wire = serde_json::to_string(&older).unwrap();
        assert!(!wire.contains("reprompt"), "(not set): expected no field | received: {wire}");

        let guarded = VaultItem { reprompt: true, ..older };
        let wire = serde_json::to_string(&guarded).unwrap();
        assert!(
            wire.contains(r#""reprompt":true"#),
            "(set): expected the field | received: {wire}"
        );
    }

    #[test]
    fn a_card_and_an_identity_list_their_plain_fields_and_an_older_listing_lists_none() {
        let card = VaultItem {
            item_type: VaultItemType::Card,
            card: Some(VaultListedCard {
                cardholder_name: Some("Ana Souza".into()),
                brand: Some("Visa".into()),
                exp_month: Some("7".into()),
                exp_year: Some("2031".into()),
            }),
            ..sample_item()
        };
        let json = serde_json::to_string(&card).unwrap();
        assert!(
            json.ends_with(
                r#""card":{"cardholder_name":"Ana Souza","brand":"Visa","exp_month":"7","exp_year":"2031"}}"#
            ),
            "received: {json}"
        );
        assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), card);

        let identity = VaultItem {
            item_type: VaultItemType::Identity,
            identity: Some(VaultListedIdentity {
                first_name: Some("Ana".into()),
                city: Some("Recife".into()),
                ..VaultListedIdentity::default()
            }),
            ..sample_item()
        };
        let json = serde_json::to_string(&identity).unwrap();
        assert!(json.ends_with(r#""identity":{"first_name":"Ana","city":"Recife"}}"#), "{json}");
        assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), identity);

        // An older daemon lists neither; an older client skips what it does not know.
        let older = serde_json::from_str::<VaultItem>(r#"{"id":"1","name":"V","type":"card"}"#);
        assert_eq!(older.map(|item| (item.card, item.identity)).ok(), Some((None, None)));
        let mut newer: serde_json::Value = serde_json::to_value(&card).unwrap();
        newer["a_field_from_the_future"] = serde_json::json!(1);
        assert!(serde_json::from_value::<VaultItem>(newer).is_ok());
    }

    #[test]
    fn the_listed_identity_fields_are_the_identity_fields_less_its_three_numbers() {
        let listed: Vec<&str> =
            VaultListedIdentity::default().named().iter().map(|(name, _)| *name).collect();
        let secrets = ["ssn", "passport_number", "license_number"];
        let written: Vec<&str> = VaultIdentityFields::default()
            .named()
            .iter()
            .map(|(name, _)| *name)
            .filter(|name| !secrets.contains(name))
            .collect();
        let (mut listed_sorted, mut written_sorted) = (listed.clone(), written);
        listed_sorted.sort_unstable();
        written_sorted.sort_unstable();
        assert_eq!(listed_sorted, written_sorted);
        // No name of a secret can reach the listing's wire form.
        let full = VaultListedIdentity {
            title: Some("x".into()),
            first_name: Some("x".into()),
            middle_name: Some("x".into()),
            last_name: Some("x".into()),
            username: Some("x".into()),
            company: Some("x".into()),
            email: Some("x".into()),
            phone: Some("x".into()),
            address1: Some("x".into()),
            address2: Some("x".into()),
            address3: Some("x".into()),
            city: Some("x".into()),
            state: Some("x".into()),
            postal_code: Some("x".into()),
            country: Some("x".into()),
        };
        let json = serde_json::to_string(&full).unwrap();
        for secret in secrets.iter().chain(&["number", "code"]) {
            assert!(
                !json.contains(&format!("\"{secret}\"")),
                "(listed identity): expected no field {secret} | received: {json}"
            );
        }
        let card = serde_json::to_string(&VaultListedCard::default()).unwrap();
        assert_eq!(card, "{}");
    }

    #[test]
    fn an_item_lists_its_custom_fields_by_name_and_kind_and_reads_a_newer_kind_as_other() {
        let field = |name: &str, kind| VaultFieldSummary { name: name.into(), kind };
        let listed = VaultItem {
            custom_fields: Some(vec![
                field("team", VaultFieldKind::Text),
                field("PIN", VaultFieldKind::Hidden),
                field("admin", VaultFieldKind::Boolean),
                field("login", VaultFieldKind::Linked),
            ]),
            ..sample_item()
        };
        let json = serde_json::to_string(&listed).unwrap();
        assert!(
            json.ends_with(
                r#""custom_fields":[{"name":"team","kind":"text"},{"name":"PIN","kind":"hidden"},{"name":"admin","kind":"boolean"},{"name":"login","kind":"linked"}]}"#
            ),
            "received: {json}"
        );
        assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), listed);
        let newer: VaultFieldSummary =
            serde_json::from_str(r#"{"name":"x","kind":"date"}"#).unwrap();
        assert_eq!(newer.kind, VaultFieldKind::Other);
        // An older daemon says nothing of the kinds.
        let older: VaultItem =
            serde_json::from_str(r#"{"id":"1","name":"GitHub","type":"login"}"#).unwrap();
        assert_eq!(older.custom_fields, None);
    }

    #[test]
    fn an_item_says_why_a_write_would_be_refused_and_an_older_listing_says_nothing() {
        let refused = VaultItem {
            edit_refusal: Some("(vault edit \"GitHub\"): expected a personal item".into()),
            trash_refusal: Some("(vault rm \"GitHub\"): expected a personal item".into()),
            ..sample_item()
        };
        let json = serde_json::to_string(&refused).unwrap();
        assert!(
            json.ends_with(
                r#""edit_refusal":"(vault edit \"GitHub\"): expected a personal item","trash_refusal":"(vault rm \"GitHub\"): expected a personal item"}"#
            ),
            "received: {json}"
        );
        assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), refused);
        // A writable item, and the listing of a daemon older than the fields, carry neither.
        let writable = serde_json::to_string(&sample_item()).unwrap();
        assert!(!writable.contains("refusal"), "received: {writable}");
        let older = r#"{"id":"1","name":"GitHub","type":"login"}"#;
        let read = serde_json::from_str::<VaultItem>(older).unwrap();
        assert_eq!((read.edit_refusal, read.trash_refusal), (None, None));
    }

    #[test]
    fn an_item_says_where_it_is_filed_and_which_fields_are_set_only_when_there_is_something() {
        let filed = VaultItem {
            favorite: true,
            folder: Some("Work".into()),
            filled_fields: Some(vec!["password".into(), "Recovery".into()]),
            ..sample_item()
        };
        let json = serde_json::to_string(&filed).unwrap();
        assert!(
            json.ends_with(
                r#""favorite":true,"folder":"Work","filled_fields":["password","Recovery"]}"#
            ),
            "received: {json}"
        );
        assert_eq!(serde_json::from_str::<VaultItem>(&json).unwrap(), filed);
        // Nothing set is not the same as not said: an empty list stays on the wire.
        let bare = VaultItem { filled_fields: Some(Vec::new()), ..sample_item() };
        let json = serde_json::to_string(&bare).unwrap();
        assert!(json.ends_with(r#""filled_fields":[]}"#), "received: {json}");
        assert!(!json.contains("favorite") && !json.contains("folder"), "received: {json}");
    }

    fn sample_field() -> VaultFieldValue {
        VaultFieldValue {
            item: "GitHub".into(),
            item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            field: "totp".into(),
            value: SecretText::new("492039".into()),
            seconds_remaining: Some(17),
        }
    }

    #[test]
    fn item_answers_have_a_stable_wire_form() {
        let mut line = Vec::new();
        write_response(&mut line, &Response::VaultItems { items: vec![sample_item()] }).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-items\",\"items\":[{\"id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
             \"name\":\"GitHub\",\"type\":\"login\",\"subtitle\":\"ana\",\"uris\":[\"https://github.com\"]}]}\n"
        );
        let mut line = Vec::new();
        let password = VaultFieldValue {
            field: "password".into(),
            value: SecretText::new("hunter2".into()),
            seconds_remaining: None,
            ..sample_field()
        };
        write_response(&mut line, &Response::VaultField(password)).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-field\",\"item\":\"GitHub\",\"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\",\
             \"field\":\"password\",\"value\":\"hunter2\"}\n"
        );
    }

    #[test]
    fn an_item_type_from_a_newer_daemon_reads_as_other() {
        let item: VaultItem =
            serde_json::from_str(r#"{"id":"1","name":"n","type":"hologram"}"#).unwrap();
        assert_eq!(
            (item.item_type, item.subtitle, item.uris),
            (VaultItemType::Other, None, vec![])
        );
    }

    #[test]
    fn a_secret_value_never_shows_in_debug_output() {
        let field = sample_field();
        assert_eq!(field.value.expose(), "492039");
        let printed = format!("{field:?}");
        assert!(!printed.contains("492039"), "received: {printed}");
        assert!(printed.contains("value: Secret(<redacted>)"), "received: {printed}");
    }

    fn api_key_login(accept_kdf_change: bool) -> Request {
        Request::VaultLoginApiKey {
            client_id: SecretText::new("user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f".into()),
            client_secret: SecretText::new("s3cretKey".into()),
            accept_kdf_change,
        }
    }

    #[test]
    fn a_single_sign_on_has_a_stable_wire_form_and_leaves_out_what_is_not_given() {
        for (organization, accept_kdf_change, wire) in [
            (None, false, "{\"version\":1,\"request\":\"vault-login-sso\"}\n"),
            (
                Some("acme".to_owned()),
                true,
                "{\"version\":1,\"request\":\"vault-login-sso\",\"organization\":\"acme\",\
                 \"accept_kdf_change\":true}\n",
            ),
        ] {
            let request = Request::VaultLoginSso { organization, accept_kdf_change };
            let mut line = Vec::new();
            write_request(&mut line, &request).unwrap();
            assert_eq!(String::from_utf8_lossy(&line), wire);
            let read = read_request(&mut line.as_slice()).unwrap().unwrap().unwrap();
            assert_eq!(read.request, request);
        }
    }

    #[test]
    fn an_api_key_login_has_a_stable_wire_form_and_hides_the_key_from_debug() {
        assert_eq!(
            request_line(&api_key_login(false)),
            "{\"version\":1,\"request\":\"vault-login-api-key\",\
             \"client_id\":\"user.6f2b1c0e-3d4a-4b5c-8d9e-0a1b2c3d4e5f\",\
             \"client_secret\":\"s3cretKey\"}\n"
        );
        assert!(request_line(&api_key_login(true)).ends_with(",\"accept_kdf_change\":true}\n"));
        let printed = format!("{:?}", api_key_login(false));
        assert!(
            !printed.contains("s3cretKey") && !printed.contains("6f2b1c0e"),
            "(Debug): expected neither half of the key | received: {printed}"
        );
        // A line without the secret is malformed, not taken for another request.
        let error = decode_request(
            b"{\"version\":1,\"request\":\"vault-login-api-key\",\"client_id\":\"user.1\"}",
        )
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Malformed, "{error}");
    }

    fn sample_login() -> VaultLogin {
        VaultLogin {
            name: "GitHub".into(),
            username: Some("ana".into()),
            password: Some(SecretText::new("hunter2".into())),
            totp: Some(SecretText::new("JBSWY3DPEHPK3PXP".into())),
            uris: vec!["https://github.com".into()],
            notes: Some(SecretText::new("recovery codes in the safe".into())),
            fields: vec![VaultCustomField {
                name: "PIN".into(),
                value: SecretText::new("4321".into()),
                hidden: Some(true),
                kind: None,
            }],
            favorite: true,
            folder: Some("Work/Servers".into()),
        }
    }

    fn sample_changes() -> VaultLoginChanges {
        VaultLoginChanges {
            username: Some("ana@work.example".into()),
            password: Some(SecretText::new("n3w-secret".into())),
            uris: Some(Vec::new()),
            fields: vec![VaultCustomField {
                name: "Region".into(),
                value: SecretText::new("eu".into()),
                hidden: None,
                kind: None,
            }],
            remove_fields: vec!["PIN".into()],
            favorite: Some(false),
            folder: Some(String::new()),
            ..VaultLoginChanges::default()
        }
    }

    #[test]
    fn write_requests_have_a_stable_wire_form_and_hide_their_secrets_from_debug() {
        assert_eq!(
            request_line(&Request::VaultCreateLogin { login: sample_login() }),
            "{\"version\":1,\"request\":\"vault-create-login\",\"login\":{\"name\":\"GitHub\",\
             \"username\":\"ana\",\"password\":\"hunter2\",\"totp\":\"JBSWY3DPEHPK3PXP\",\
             \"uris\":[\"https://github.com\"],\"notes\":\"recovery codes in the safe\",\
             \"fields\":[{\"name\":\"PIN\",\"value\":\"4321\",\"hidden\":true}],\"favorite\":true,\
             \"folder\":\"Work/Servers\"}}\n"
        );
        assert_eq!(
            request_line(&Request::VaultEditLogin {
                item: "GitHub".into(),
                changes: sample_changes()
            }),
            "{\"version\":1,\"request\":\"vault-edit-login\",\"item\":\"GitHub\",\"changes\":{\
             \"username\":\"ana@work.example\",\"password\":\"n3w-secret\",\"uris\":[],\
             \"fields\":[{\"name\":\"Region\",\"value\":\"eu\"}],\"remove_fields\":[\"PIN\"],\
             \"favorite\":false,\"folder\":\"\"}}\n"
        );
        assert_eq!(
            request_line(&Request::VaultTrash { item: "GitHub".into() }),
            "{\"version\":1,\"request\":\"vault-trash\",\"item\":\"GitHub\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultGeneratePassword { rules: PasswordRules::default() }),
            "{\"version\":1,\"request\":\"vault-generate-password\",\"rules\":{\"length\":20,\
             \"lowercase\":true,\"uppercase\":true,\"digits\":true,\"symbols\":true,\
             \"avoid_ambiguous\":false}}\n"
        );
        let printed = format!(
            "{:?} {:?}",
            Request::VaultCreateLogin { login: sample_login() },
            Request::VaultEditLogin { item: "GitHub".into(), changes: sample_changes() }
        );
        for secret in ["hunter2", "JBSWY3DPEHPK3PXP", "recovery codes", "4321", "n3w-secret"] {
            assert!(
                !printed.contains(secret),
                "(Debug of a write): expected no {secret:?} | received: {printed}"
            );
        }
    }

    fn sample_note() -> VaultNote {
        VaultNote {
            name: "Wifi".into(),
            notes: Some(SecretText::new("passphrase: correct horse".into())),
            fields: Vec::new(),
            favorite: false,
            folder: None,
        }
    }

    fn sample_card() -> VaultCard {
        VaultCard {
            name: "Visa".into(),
            cardholder_name: Some("Ana Silva".into()),
            brand: Some("Visa".into()),
            number: Some(SecretText::new("4111111111111111".into())),
            exp_month: Some("3".into()),
            exp_year: Some("2031".into()),
            code: Some(SecretText::new("737".into())),
            ..VaultCard::default()
        }
    }

    fn sample_card_changes() -> VaultCardChanges {
        VaultCardChanges {
            exp_year: Some("2035".into()),
            code: Some(SecretText::new("912".into())),
            remove_fields: vec!["bank".into()],
            ..VaultCardChanges::default()
        }
    }

    fn sample_identity() -> VaultIdentity {
        VaultIdentity {
            name: "Ana".into(),
            identity: VaultIdentityFields {
                first_name: Some("Ana".into()),
                email: Some("ana@example.com".into()),
                ssn: Some(SecretText::new("123-45-6789".into())),
                passport_number: Some(SecretText::new("P9876543".into())),
                ..VaultIdentityFields::default()
            },
            ..VaultIdentity::default()
        }
    }

    fn sample_identity_changes() -> VaultIdentityChanges {
        VaultIdentityChanges {
            identity: VaultIdentityFields {
                city: Some("Porto".into()),
                license_number: Some(SecretText::new("D1234-5678".into())),
                ..VaultIdentityFields::default()
            },
            favorite: Some(true),
            ..VaultIdentityChanges::default()
        }
    }

    #[test]
    fn item_type_writes_have_a_stable_wire_form_and_hide_their_secrets_from_debug() {
        assert_eq!(
            request_line(&Request::VaultCreateCard { card: sample_card() }),
            "{\"version\":1,\"request\":\"vault-create-card\",\"card\":{\"name\":\"Visa\",\
             \"cardholder_name\":\"Ana Silva\",\"brand\":\"Visa\",\"number\":\"4111111111111111\",\
             \"exp_month\":\"3\",\"exp_year\":\"2031\",\"code\":\"737\"}}\n"
        );
        assert_eq!(
            request_line(&Request::VaultEditIdentity {
                item: "Ana".into(),
                changes: sample_identity_changes()
            }),
            "{\"version\":1,\"request\":\"vault-edit-identity\",\"item\":\"Ana\",\"changes\":{\
             \"identity\":{\"city\":\"Porto\",\"license_number\":\"D1234-5678\"},\
             \"favorite\":true}}\n"
        );
        assert_eq!(
            request_line(&Request::VaultRestore { item: "GitHub".into() }),
            "{\"version\":1,\"request\":\"vault-restore\",\"item\":\"GitHub\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultTrashed { search: None, prompt: true }),
            "{\"version\":1,\"request\":\"vault-trashed\"}\n"
        );
        let printed = format!(
            "{:?} {:?} {:?} {:?} {:?}",
            Request::VaultCreateNote { note: sample_note() },
            Request::VaultCreateCard { card: sample_card() },
            Request::VaultEditCard { item: "Visa".into(), changes: sample_card_changes() },
            Request::VaultCreateIdentity { identity: sample_identity() },
            Request::VaultEditIdentity { item: "Ana".into(), changes: sample_identity_changes() },
        );
        for secret in
            ["correct horse", "4111111111111111", "737", "912", "123-45-6789", "P9876543", "D1234"]
        {
            assert!(
                !printed.contains(secret),
                "(Debug of a write): expected no {secret:?} | received: {printed}"
            );
        }
    }

    #[test]
    fn item_type_changes_name_what_they_touch_and_never_a_value() {
        assert_eq!(sample_card_changes().touched(), ["exp_year", "code", "bank"]);
        assert_eq!(sample_identity_changes().touched(), ["city", "license_number", "favorite"]);
        let note = VaultNoteChanges {
            name: Some("Router".into()),
            notes: Some(SecretText::new("new text".into())),
            remove_fields: vec!["old".into()],
            ..VaultNoteChanges::default()
        };
        assert_eq!(note.touched(), ["name", "notes", "old"]);
        assert!(VaultCardChanges::default().touched().is_empty());
    }

    fn sample_ssh_key_changes() -> VaultSshKeyChanges {
        VaultSshKeyChanges {
            name: Some("laptop work".into()),
            folder: Some("Work/Servers".into()),
            policy: VaultSshKeyPolicy {
                gate: Some("confirm".into()),
                origins: Some(vec!["local".into(), "wsl".into()]),
                ..VaultSshKeyPolicy::default()
            },
            reset_policy: vec!["retain".into(), "gate".into()],
            ..VaultSshKeyChanges::default()
        }
    }

    #[test]
    fn an_ssh_key_edit_touches_each_policy_field_once_and_travels_without_what_it_leaves() {
        assert_eq!(
            sample_ssh_key_changes().touched(),
            ["name", FOLDER_FIELD, "chaveiro.gate", "chaveiro.origins", "chaveiro.retain"],
            "(touched): expected the name, the folder, then each chaveiro.* field once"
        );
        assert!(VaultSshKeyChanges::default().touched().is_empty());
        let notes = VaultSshKeyChanges {
            notes: Some(SecretText::new(String::new())),
            ..VaultSshKeyChanges::default()
        };
        assert_eq!(notes.touched(), ["notes"], "(empty notes): expected them touched");
        let line =
            request_line(&Request::VaultEditSshKey { item: "k".into(), changes: notes.clone() });
        assert_eq!(
            line,
            "{\"version\":1,\"request\":\"vault-edit-ssh-key\",\"item\":\"k\",\"changes\":{\"notes\":\
             \"\"}}\n"
        );
        // The names a reset takes are the ones a policy writes.
        use chaveiro_core::policy_change::PolicySetting;
        let every = VaultSshKeyPolicy {
            gate: Some("none".into()),
            retain: Some("8h".into()),
            max_retain: Some("1d".into()),
            relock_on: Some(Vec::new()),
            origins: Some(vec!["local".into()]),
            prompt: Some("any".into()),
            burst: Some(true),
            sign_session: Some("1h".to_owned()),
        };
        let written: Vec<&str> = every.settings().into_iter().map(|(name, _)| name).collect();
        assert_eq!(written, PolicySetting::ALL.map(PolicySetting::as_str));
        assert!(capabilities().iter().any(|name| name == "vault-edit-ssh-key"));
        assert_eq!(
            Request::VaultEditSshKey { item: "k".into(), changes: notes }.answer_wait(),
            AnswerWait::OnPerson
        );
    }

    #[test]
    fn a_folder_is_touched_on_every_kind_even_when_empty_and_left_out_of_the_wire_when_none() {
        let folder = Some(String::new());
        let touched = [
            VaultLoginChanges { folder: folder.clone(), ..VaultLoginChanges::default() }.touched(),
            VaultNoteChanges { folder: folder.clone(), ..VaultNoteChanges::default() }.touched(),
            VaultCardChanges { folder: folder.clone(), ..VaultCardChanges::default() }.touched(),
            VaultIdentityChanges { folder, ..VaultIdentityChanges::default() }.touched(),
        ];
        for names in &touched {
            assert_eq!(names, &[FOLDER_FIELD], "(touched): expected the folder alone");
        }
        let note = VaultNote { name: "n".into(), ..VaultNote::default() };
        assert_eq!(serde_json::to_string(&note).unwrap(), r#"{"name":"n"}"#);
        let card = serde_json::from_str::<VaultCard>(r#"{"name":"c","folder":"Bank"}"#).unwrap();
        assert_eq!(card.folder.as_deref(), Some("Bank"));
        assert!(capabilities().iter().any(|name| name == capability::FOLDER));
    }

    #[test]
    fn a_field_order_is_touched_on_every_kind_and_left_out_of_the_wire_when_none() {
        let order = Some(vec!["PIN".to_owned(), "team".to_owned()]);
        let touched = [
            VaultLoginChanges { field_order: order.clone(), ..VaultLoginChanges::default() }
                .touched(),
            VaultNoteChanges { field_order: order.clone(), ..VaultNoteChanges::default() }
                .touched(),
            VaultCardChanges { field_order: order.clone(), ..VaultCardChanges::default() }
                .touched(),
            VaultIdentityChanges { field_order: order.clone(), ..VaultIdentityChanges::default() }
                .touched(),
        ];
        for names in &touched {
            assert_eq!(names, &[FIELD_ORDER_TOUCHED], "(touched): expected the order alone");
        }
        let card = VaultCardChanges { field_order: order, ..VaultCardChanges::default() };
        let json = serde_json::to_string(&card).unwrap();
        assert_eq!(json, r#"{"field_order":["PIN","team"]}"#);
        assert_eq!(serde_json::from_str::<VaultCardChanges>(&json).unwrap(), card);
        // A client older than the order sends none, and keeps the order.
        let older: VaultCardChanges = serde_json::from_str("{}").unwrap();
        assert_eq!(older.field_order, None);
        assert_eq!(serde_json::to_string(&older).unwrap(), "{}");
    }

    #[test]
    fn identity_fields_are_named_in_the_clients_order_and_empty_when_none_is_set() {
        let fields = sample_identity().identity;
        let named = fields.named();
        assert_eq!(named.len(), 18);
        assert_eq!(named[0].0, "title");
        assert_eq!(named[14], ("ssn", Some("123-45-6789")));
        assert_eq!(named[17], ("license_number", None));
        assert!(!fields.is_empty());
        assert!(VaultIdentityFields::default().is_empty());
    }

    #[test]
    fn a_custom_field_of_a_kind_carries_hidden_beside_it_for_an_older_daemon() {
        let checkbox = VaultCustomField::of_kind(
            "admin".into(),
            SecretText::new("true".into()),
            VaultFieldKind::Boolean,
        );
        let json = serde_json::to_string(&checkbox).unwrap();
        assert_eq!(json, r#"{"name":"admin","value":"true","hidden":false,"kind":"boolean"}"#);
        assert_eq!(serde_json::from_str::<VaultCustomField>(&json).unwrap(), checkbox);
        let hidden = VaultCustomField::of_kind(
            "PIN".into(),
            SecretText::new("4321".into()),
            VaultFieldKind::Hidden,
        );
        assert_eq!((hidden.hidden, hidden.kind), (Some(true), Some(VaultFieldKind::Hidden)));
        // A field from an older client names no kind; the hidden flag alone decides.
        let older: VaultCustomField =
            serde_json::from_str(r#"{"name":"PIN","value":"4321","hidden":true}"#).unwrap();
        assert_eq!((older.hidden, older.kind), (Some(true), None));
        // A kind this version does not know reads as other, which a daemon refuses.
        let newer: VaultCustomField =
            serde_json::from_str(r#"{"name":"d","value":"x","kind":"date"}"#).unwrap();
        assert_eq!(newer.kind, Some(VaultFieldKind::Other));
    }

    #[test]
    fn a_write_request_without_its_required_parts_is_malformed() {
        for line in [
            &b"{\"version\":1,\"request\":\"vault-create-login\"}"[..],
            b"{\"version\":1,\"request\":\"vault-create-login\",\"login\":{\"username\":\"ana\"}}",
            b"{\"version\":1,\"request\":\"vault-edit-login\",\"changes\":{}}",
            b"{\"version\":1,\"request\":\"vault-trash\"}",
        ] {
            let error = decode_request(line).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::Malformed,
                "(line {}): expected malformed | received: {error}",
                String::from_utf8_lossy(line)
            );
        }
        // Rules left out, wholly or in part, are the defaults.
        let partial = decode_request(
            b"{\"version\":1,\"request\":\"vault-generate-password\",\"rules\":{\"length\":32}}",
        )
        .unwrap();
        assert_eq!(
            partial.request,
            Request::VaultGeneratePassword {
                rules: PasswordRules { length: 32, ..PasswordRules::default() }
            }
        );
        let bare =
            decode_request(b"{\"version\":1,\"request\":\"vault-generate-password\"}").unwrap();
        assert_eq!(
            bare.request,
            Request::VaultGeneratePassword { rules: PasswordRules::default() }
        );
    }

    /// Stands in for an imported private key.
    const IMPORTED_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n";

    fn generated_ssh_key() -> VaultNewSshKey {
        VaultNewSshKey {
            name: "deploy".into(),
            material: SshKeyMaterial::Generate { algorithm: "ed25519".into() },
            notes: None,
            favorite: false,
            policy: VaultSshKeyPolicy {
                gate: Some("none".into()),
                origins: Some(vec!["local".into(), "wsl".into()]),
                ..VaultSshKeyPolicy::default()
            },
            folder: None,
        }
    }

    fn imported_ssh_key() -> VaultNewSshKey {
        VaultNewSshKey {
            name: "laptop".into(),
            material: SshKeyMaterial::Import { private_key: SecretText::new(IMPORTED_PEM.into()) },
            notes: Some(SecretText::new("old laptop".into())),
            favorite: true,
            policy: VaultSshKeyPolicy::default(),
            folder: None,
        }
    }

    #[test]
    fn a_new_ssh_key_folder_is_on_the_wire_only_when_given() {
        let filed = VaultNewSshKey { folder: Some("Work/Servers".into()), ..generated_ssh_key() };
        let line = request_line(&Request::VaultCreateSshKey { key: filed.clone() });
        assert!(
            line.contains(",\"folder\":\"Work/Servers\"}"),
            "(new key with a folder): expected a folder member | received: {line}"
        );
        let back = decode_request(line.trim_end().as_bytes()).unwrap();
        assert_eq!(back.request, Request::VaultCreateSshKey { key: filed });
        let bare = request_line(&Request::VaultCreateSshKey { key: generated_ssh_key() });
        assert!(
            !bare.contains("folder"),
            "(new key without a folder): expected no folder member | received: {bare}"
        );
    }

    #[test]
    fn a_key_file_to_decrypt_has_a_stable_wire_form_and_hides_both_secrets() {
        let key = VaultNewSshKey {
            name: String::new(),
            material: SshKeyMaterial::ImportFile {
                contents: SecretText::new(IMPORTED_PEM.into()),
                passphrase: Some(SecretText::new("hunter2".into())),
                file_name: Some("id_ed25519".into()),
            },
            notes: None,
            favorite: false,
            policy: VaultSshKeyPolicy::default(),
            folder: None,
        };
        let line = request_line(&Request::VaultCreateSshKey { key: key.clone() });
        assert_eq!(
            line,
            "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"\",\
             \"material\":{\"import-file\":{\"contents\":\"-----BEGIN OPENSSH PRIVATE KEY-----\
             \\nb3Blbn\\n\",\"passphrase\":\"hunter2\",\"file_name\":\"id_ed25519\"}}}}\n"
        );
        let back = decode_request(line.trim_end().as_bytes()).unwrap();
        assert_eq!(back.request, Request::VaultCreateSshKey { key: key.clone() });
        let printed = format!("{key:?}");
        assert!(
            !printed.contains("b3Blbn") && !printed.contains("hunter2"),
            "(Debug of an import-file): expected no secret | received: {printed}"
        );
        let code: ErrorCode = serde_json::from_str("\"wrong-passphrase\"").unwrap();
        assert_eq!(code, ErrorCode::WrongPassphrase);
    }

    #[test]
    fn ssh_key_requests_have_a_stable_wire_form_and_hide_the_key_from_debug() {
        assert_eq!(
            request_line(&Request::VaultCreateSshKey { key: generated_ssh_key() }),
            "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"deploy\",\
             \"material\":{\"generate\":{\"algorithm\":\"ed25519\"}},\"policy\":{\"gate\":\
             \"none\",\"origins\":[\"local\",\"wsl\"]}}}\n"
        );
        let imported = request_line(&Request::VaultCreateSshKey { key: imported_ssh_key() });
        assert_eq!(
            imported,
            "{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"laptop\",\
             \"material\":{\"import\":{\"private_key\":\"-----BEGIN OPENSSH PRIVATE KEY-----\\n\
             b3Blbn\\n\"}},\"notes\":\"old laptop\",\"favorite\":true}}\n"
        );
        let back = decode_request(imported.trim_end().as_bytes()).unwrap();
        assert_eq!(back.request, Request::VaultCreateSshKey { key: imported_ssh_key() });
        let printed = format!("{:?}", Request::VaultCreateSshKey { key: imported_ssh_key() });
        assert!(
            !printed.contains("b3Blbn") && !printed.contains("old laptop"),
            "(Debug of an import): expected no secret | received: {printed}"
        );
        for line in [
            &b"{\"version\":1,\"request\":\"vault-create-ssh-key\"}"[..],
            b"{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"x\"}}",
            b"{\"version\":1,\"request\":\"vault-create-ssh-key\",\"key\":{\"name\":\"x\",\
              \"material\":{\"steal\":{}}}}",
        ] {
            let error = decode_request(line).unwrap_err();
            assert_eq!(
                error.code,
                ErrorCode::Malformed,
                "(line {}): expected malformed | received: {error}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn policy_settings_come_in_configuration_order_with_lists_joined() {
        let policy = VaultSshKeyPolicy {
            burst: Some(false),
            origins: Some(vec!["local".into(), "forwarded:*.example.com".into()]),
            relock_on: Some(Vec::new()),
            gate: Some("confirm".into()),
            ..VaultSshKeyPolicy::default()
        };
        assert_eq!(
            policy.settings(),
            [
                ("gate", "confirm".to_owned()),
                ("relock_on", String::new()),
                ("origins", "local,forwarded:*.example.com".to_owned()),
                ("burst", "false".to_owned()),
            ]
        );
        assert!(!policy.is_empty());
        assert!(
            VaultSshKeyPolicy::default().is_empty()
                && VaultSshKeyPolicy::default().settings().is_empty()
        );
    }

    #[test]
    fn a_created_ssh_key_answer_carries_the_authorized_keys_line() {
        let created = VaultSshKeyCreated {
            item: "deploy".into(),
            item_id: "0b9c1a6e".into(),
            public_key: "ssh-ed25519 AAAAC3Nza".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            sync_problem: None,
            served: true,
            not_served: None,
        };
        let mut line = Vec::new();
        write_response(&mut line, &Response::VaultSshKeyCreated(created.clone())).unwrap();
        let line = String::from_utf8(line).unwrap();
        assert_eq!(
            line,
            "{\"response\":\"vault-ssh-key-created\",\"item\":\"deploy\",\"item_id\":\"0b9c1a6e\",\
             \"public_key\":\"ssh-ed25519 AAAAC3Nza\",\"fingerprint\":\"SHA256:abc\",\
             \"algorithm\":\"ED25519\",\"served\":true}\n"
        );
        let back: Response = serde_json::from_str(&line).unwrap();
        assert_eq!(back, Response::VaultSshKeyCreated(created));

        let shadowed = VaultSshKeyCreated {
            served: false,
            not_served: Some("the same key as file key \"work\", which is served".into()),
            ..created_like("deploy")
        };
        let json = serde_json::to_value(&shadowed).unwrap();
        assert_eq!(
            (json["served"].clone(), json["not_served"].clone()),
            (
                serde_json::json!(false),
                serde_json::json!("the same key as file key \"work\", which is served")
            )
        );
    }

    fn created_like(item: &str) -> VaultSshKeyCreated {
        VaultSshKeyCreated {
            item: item.into(),
            item_id: "0b9c1a6e".into(),
            public_key: "ssh-ed25519 AAAAC3Nza".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            sync_problem: None,
            served: true,
            not_served: None,
        }
    }

    #[test]
    fn a_custom_field_says_its_kind_only_when_asked_for_one() {
        let field = |hidden| VaultCustomField {
            name: "pin".into(),
            value: SecretText::new("1".into()),
            hidden,
            kind: None,
        };
        let json = |hidden| serde_json::to_string(&field(hidden)).unwrap();
        assert_eq!(json(None), "{\"name\":\"pin\",\"value\":\"1\"}");
        assert_eq!(json(Some(false)), "{\"name\":\"pin\",\"value\":\"1\",\"hidden\":false}");
        let read: VaultCustomField = serde_json::from_str(&json(Some(true))).unwrap();
        assert_eq!(read, field(Some(true)));
    }

    #[test]
    fn changes_name_what_they_touch_and_never_a_value() {
        assert_eq!(
            sample_changes().touched(),
            ["username", "password", "uri", "favorite", "folder", "Region", "PIN"]
        );
        let both = VaultLoginChanges {
            name: Some("Git".into()),
            fields: vec![VaultCustomField {
                name: "PIN".into(),
                value: SecretText::new("1".into()),
                hidden: Some(true),
                kind: None,
            }],
            remove_fields: vec!["PIN".into()],
            ..VaultLoginChanges::default()
        };
        assert_eq!(both.touched(), ["name", "PIN"], "(a field set and removed): expected it once");
        assert!(VaultLoginChanges::default().touched().is_empty());
    }

    #[test]
    fn write_answers_have_a_stable_wire_form() {
        let line = |response: &Response| {
            let mut line = Vec::new();
            write_response(&mut line, response).unwrap();
            String::from_utf8(line).unwrap()
        };
        let written = VaultWritten {
            item: "GitHub".into(),
            item_id: "0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10".into(),
            sync_problem: None,
            deleted_for_good: false,
        };
        assert_eq!(
            line(&Response::VaultWritten(written.clone())),
            "{\"response\":\"vault-written\",\"item\":\"GitHub\",\
             \"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\"}\n"
        );
        // Only a delete for good says so, and an answer from an older daemon reads as a move.
        let deleted = VaultWritten { deleted_for_good: true, ..written.clone() };
        let json = line(&Response::VaultWritten(deleted.clone()));
        assert!(json.ends_with(",\"deleted_for_good\":true}\n"), "received: {json}");
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Response::VaultWritten(deleted));
        let older: Response = serde_json::from_str(
            "{\"response\":\"vault-written\",\"item\":\"GitHub\",\
             \"item_id\":\"0b9c1a6e-5f43-4d0a-9c1e-2a7f3b8d4e10\"}",
        )
        .unwrap();
        assert_eq!(
            older,
            Response::VaultWritten(written.clone()),
            "(older daemon's answer): expected deleted_for_good false"
        );
        let unsynced = VaultWritten { sync_problem: Some("server unreachable".into()), ..written };
        let json = line(&Response::VaultWritten(unsynced.clone()));
        assert!(json.ends_with(",\"sync_problem\":\"server unreachable\"}\n"), "received: {json}");
        let back: Response = serde_json::from_str(&json).unwrap();
        assert_eq!(back, Response::VaultWritten(unsynced));
        let generated = Response::GeneratedPassword { password: SecretText::new("x8!Kq".into()) };
        assert_eq!(
            line(&generated),
            "{\"response\":\"generated-password\",\"password\":\"x8!Kq\"}\n"
        );
        assert!(!format!("{generated:?}").contains("x8!Kq"));
    }

    #[test]
    fn a_settings_edit_writes_each_value_as_the_file_does() {
        let request = Request::SettingsSet {
            settings: vec![
                SettingEdit {
                    setting: "vault.relock_on".into(),
                    value: Some(SettingValue::List(vec!["suspend".into()])),
                },
                SettingEdit {
                    setting: "window.tray".into(),
                    value: Some(SettingValue::Flag(true)),
                },
                SettingEdit {
                    setting: "vault.lock_after".into(),
                    value: Some(SettingValue::Text("never".into())),
                },
                SettingEdit { setting: "agent.language".into(), value: None },
            ],
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "request": "settings-set",
                "settings": [
                    { "setting": "vault.relock_on", "value": ["suspend"] },
                    { "setting": "window.tray", "value": true },
                    { "setting": "vault.lock_after", "value": "never" },
                    { "setting": "agent.language" }
                ]
            }),
            "(settings-set): expected each value in the file's own form"
        );
        assert_eq!(serde_json::from_value::<Request>(json).unwrap(), request);
    }

    #[test]
    fn a_terminal_ask_about_a_write_has_a_stable_wire_form() {
        let ask = TerminalAsk {
            ask: TerminalSecret::MasterPassword,
            action: TerminalAction::Trash,
            subject: TerminalSubject::VaultItem { item: "GitHub".into() },
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        };
        let json = serde_json::to_string(&ask).unwrap();
        assert_eq!(
            json,
            "{\"ask\":\"master-password\",\"action\":\"trash\",\"subject\":{\"type\":\"vault-item\",\"item\":\"GitHub\"}}"
        );
        assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
        let save: TerminalAction = serde_json::from_str("\"save\"").unwrap();
        assert_eq!(save, TerminalAction::Save);
        assert_eq!(
            serde_json::to_string(&TerminalAction::Delete).unwrap(),
            "\"delete\"",
            "(delete action): expected the kebab-case wire name"
        );
    }

    #[test]
    fn a_terminal_ask_names_its_vault_only_when_it_has_one() {
        let unlock = TerminalAsk {
            ask: TerminalSecret::MasterPassword,
            action: TerminalAction::Unlock,
            subject: TerminalSubject::Database { path: "/home/ana/work.kdbx".into() },
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: Some("work".into()),
            confirm_word: None,
        };
        let json = serde_json::to_value(&unlock).unwrap();
        assert_eq!(json["vault"], "work", "(ask beside several vaults): received: {json}");
        let only_vault = serde_json::to_value(TerminalAsk { vault: None, ..unlock }).unwrap();
        assert!(
            only_vault.get("vault").is_none(),
            "(ask of the only vault): expected no vault field | received: {only_vault}"
        );
    }

    #[test]
    fn a_terminal_ask_for_a_new_database_password_has_a_stable_wire_form() {
        let ask = TerminalAsk {
            ask: TerminalSecret::NewPassword,
            action: TerminalAction::CreateDatabase,
            subject: TerminalSubject::Database { path: "/home/ana/vault.kdbx".into() },
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        };
        let json = serde_json::to_string(&ask).unwrap();
        assert_eq!(
            json,
            "{\"ask\":\"new-password\",\"action\":\"create-database\",\"subject\":{\"type\":\"database\",\"path\":\"/home/ana/vault.kdbx\"}}"
        );
        assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
        assert_eq!(serde_json::to_string(&TerminalAction::ChangeKey).unwrap(), "\"change-key\"");
    }

    #[test]
    fn a_terminal_ask_about_a_folder_has_a_stable_wire_form() {
        let ask = TerminalAsk {
            ask: TerminalSecret::MasterPassword,
            action: TerminalAction::Rename,
            subject: TerminalSubject::VaultFolder { folder: "Work/Bank".into() },
            code_source: None,
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        };
        let json = serde_json::to_string(&ask).unwrap();
        assert_eq!(
            json,
            "{\"ask\":\"master-password\",\"action\":\"rename\",\"subject\":{\"type\":\"vault-folder\",\"folder\":\"Work/Bank\"}}"
        );
        assert_eq!(serde_json::from_str::<TerminalAsk>(&json).unwrap(), ask);
        // A subject a client does not know, as this one is to an older client, reads as Other.
        let newer = r#"{"type":"vault-folder-of-the-future","folder":"x"}"#;
        assert_eq!(serde_json::from_str::<TerminalSubject>(newer).unwrap(), TerminalSubject::Other);
    }

    #[test]
    fn a_new_database_and_a_changed_key_have_a_stable_wire_form() {
        let created = Response::KeepassCreated(KeepassCreated {
            path: "/home/ana/vault.kdbx".into(),
            key_file: None,
            key_file_created: false,
            key_derivation: "Argon2id".into(),
        });
        let mut line = Vec::new();
        write_response(&mut line, &created).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"keepass-created\",\"path\":\"/home/ana/vault.kdbx\",\
             \"key_derivation\":\"Argon2id\"}\n"
        );
        let changed = Response::KeepassKeyChanged(KeepassKeyChanged {
            path: "/home/ana/vault.kdbx".into(),
            password_changed: true,
            key_file: None,
            key_file_changed: false,
            key_file_created: false,
            quick_unlock_turned_off: true,
            vault_locked: false,
            old_copies: None,
        });
        let mut line = Vec::new();
        write_response(&mut line, &changed).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"keepass-key-changed\",\"path\":\"/home/ana/vault.kdbx\",\
             \"password_changed\":true,\"quick_unlock_turned_off\":true}\n"
        );
    }

    #[test]
    fn the_login_method_is_optional_and_a_newer_one_reads_as_other() {
        let mut status = serde_json::json!({
            "server": "https://vault.example.com", "state": "locked", "ssh_keys": 0,
        });
        let older: VaultStatus = serde_json::from_value(status.clone()).unwrap();
        assert_eq!(older.login_method, None, "(older daemon): expected no method");
        status["login_method"] = "api-key".into();
        let by_key: VaultStatus = serde_json::from_value(status.clone()).unwrap();
        assert_eq!(by_key.login_method, Some(VaultLoginMethod::ApiKey));
        status["login_method"] = "passkey".into();
        let newer: VaultStatus = serde_json::from_value(status).unwrap();
        assert_eq!(newer.login_method, Some(VaultLoginMethod::Other));
    }

    #[test]
    fn a_login_request_leaves_out_what_it_does_not_set() {
        assert_eq!(
            request_line(&Request::VaultLogin { email: None, accept_kdf_change: false }),
            "{\"version\":1,\"request\":\"vault-login\"}\n"
        );
        assert_eq!(
            request_line(&Request::VaultLogin {
                email: Some("ana@example.com".into()),
                accept_kdf_change: true
            }),
            "{\"version\":1,\"request\":\"vault-login\",\"email\":\"ana@example.com\",\"accept_kdf_change\":true}\n"
        );
    }

    fn sample_vault() -> VaultStatus {
        VaultStatus {
            server: "https://vault.example.com".into(),
            kind: VaultKind::Bitwarden,
            supports: VaultSupport::default(),
            state: VaultState::Locked,
            account: Some("ana@example.com".into()),
            login_required: false,
            reason: None,
            ssh_keys: 2,
            synced_seconds_ago: None,
            sync_problem: None,
            configured_email: None,
            cli_gate: None,
            clipboard_clear_seconds: None,
            login_method: None,
            warnings: Vec::new(),
            keyring_problem: None,
            trash_deletes_for_good: false,
        }
    }

    #[test]
    fn a_vault_status_says_a_trash_deletes_for_good_only_when_it_does() {
        let no_bin = VaultStatus {
            kind: VaultKind::Keepass,
            trash_deletes_for_good: true,
            ..sample_vault()
        };
        let line = serde_json::to_string(&no_bin).unwrap();
        assert!(
            line.ends_with("\"ssh_keys\":2,\"trash_deletes_for_good\":true}"),
            "(trash_deletes_for_good on the wire): expected it last, as true | received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), no_bin);
        assert!(
            !serde_json::to_string(&sample_vault()).unwrap().contains("trash_deletes_for_good"),
            "(vault with a trash): expected the field left out"
        );

        // A daemon older than the field says nothing, and its trash moves to the trash.
        let old = "{\"server\":\"~/work.kdbx\",\"kind\":\"keepass\",\"state\":\"unlocked\",\
                   \"ssh_keys\":2}";
        assert!(
            !serde_json::from_str::<VaultStatus>(old).unwrap().trash_deletes_for_good,
            "(status of an older daemon): expected a move to the trash"
        );
    }

    #[test]
    fn a_vault_status_carries_warnings_only_when_there_are_some() {
        let warned = VaultStatus {
            warnings: vec![
                VaultWarning::KdfBelowRecommended { iterations: 5000 },
                VaultWarning::KdfChanged,
            ],
            ..sample_vault()
        };
        let line = serde_json::to_string(&warned).unwrap();
        assert!(
            line.ends_with(
                "\"ssh_keys\":2,\"warnings\":[{\"warning\":\"kdf-below-recommended\",\
                 \"iterations\":5000},{\"warning\":\"kdf-changed\"}]}"
            ),
            "received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), warned);
        assert!(!serde_json::to_string(&sample_vault()).unwrap().contains("warnings"));

        // An older daemon says none; a newer one may say one this client does not know.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
        assert_eq!(serde_json::from_str::<VaultStatus>(old).unwrap().warnings, []);
        let newer = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2,\
                     \"warnings\":[{\"warning\":\"something-new\",\"detail\":1}]}";
        assert_eq!(
            serde_json::from_str::<VaultStatus>(newer).unwrap().warnings,
            [VaultWarning::Other]
        );
    }

    #[test]
    fn a_vault_status_carries_a_keyring_problem_only_when_there_is_one() {
        let blamed = VaultStatus {
            login_required: true,
            keyring_problem: Some(
                "(secret service collection \"Login\"): expected it unlocked".into(),
            ),
            ..sample_vault()
        };
        let line = serde_json::to_string(&blamed).unwrap();
        assert!(
            line.ends_with(
                "\"ssh_keys\":2,\"keyring_problem\":\"(secret service collection \\\"Login\\\"): \
                 expected it unlocked\"}"
            ),
            "(keyring problem on the wire): expected it last, as a string | received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), blamed);
        assert!(!serde_json::to_string(&sample_vault()).unwrap().contains("keyring_problem"));

        // A daemon older than the field says nothing, and the client keeps its old words.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\
                   \"login_required\":true,\"ssh_keys\":2}";
        assert_eq!(serde_json::from_str::<VaultStatus>(old).unwrap().keyring_problem, None);
    }

    #[test]
    fn a_vault_status_says_what_kind_of_source_it_is_and_what_it_can_do() {
        let file = VaultStatus {
            server: "~/work.kdbx".into(),
            kind: VaultKind::Keepass,
            supports: VaultSupport { login: false, sync: false, write: false, quick_unlock: true },
            account: None,
            ..sample_vault()
        };
        let line = serde_json::to_string(&file).unwrap();
        assert_eq!(
            line,
            "{\"server\":\"~/work.kdbx\",\"kind\":\"keepass\",\"supports\":{\"login\":false,\
             \"sync\":false,\"write\":false,\"quick_unlock\":true},\"state\":\"locked\",\
             \"login_required\":false,\"ssh_keys\":2}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), file);

        // A daemon older than the fields has one kind of vault, which does everything.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
        let old: VaultStatus = serde_json::from_str(old).unwrap();
        assert_eq!(old.kind, VaultKind::Bitwarden);
        assert_eq!(
            old.supports,
            VaultSupport { login: true, sync: true, write: true, quick_unlock: true }
        );

        // A newer daemon may have a kind and a capability this client does not know, and
        // may leave one out: what it leaves out, it has.
        let newer = "{\"server\":\"x\",\"kind\":\"something-new\",\"supports\":{\"sync\":false,\
                     \"share\":true},\"state\":\"locked\",\"ssh_keys\":0}";
        let newer: VaultStatus = serde_json::from_str(newer).unwrap();
        assert_eq!(newer.kind, VaultKind::Other);
        assert_eq!(
            newer.supports,
            VaultSupport { login: true, sync: false, write: true, quick_unlock: true }
        );
    }

    #[test]
    fn a_vault_kind_finishes_the_sentence_the_vault_is() {
        assert_eq!(VaultKind::Bitwarden.to_string(), "an account on a Bitwarden server");
        assert_eq!(VaultKind::Keepass.to_string(), "a KeePass database file");
        assert_eq!(
            VaultKind::Other.to_string(),
            "of a kind this version of chaveiro does not know"
        );
    }

    #[test]
    fn the_warnings_of_a_database_file_name_its_settings() {
        let weak = VaultWarning::KdfWeak { settings: "AES-KDF with 60000 rounds".into() };
        assert_eq!(
            serde_json::to_string(&weak).unwrap(),
            "{\"warning\":\"kdf-weak\",\"settings\":\"AES-KDF with 60000 rounds\"}"
        );
        assert_eq!(
            weak.to_string(),
            "the database's key is derived with AES-KDF with 60000 rounds, weaker than \
             recommended; raise it in the database's security settings with your KeePass client"
        );
        let weakened = VaultWarning::KdfWeakened {
            before: "Argon2d with 20 iterations, 64 MiB and parallelism 2".into(),
            now: "AES-KDF with 60000 rounds".into(),
        };
        let line = serde_json::to_string(&weakened).unwrap();
        assert_eq!(serde_json::from_str::<VaultWarning>(&line).unwrap(), weakened);
        assert_eq!(
            weakened.to_string(),
            "the database's key derivation went from Argon2d with 20 iterations, 64 MiB and \
             parallelism 2 to AES-KDF with 60000 rounds, which is weaker; if you did not change \
             it, someone else wrote the file"
        );
    }

    #[test]
    fn a_vault_warning_reads_as_plain_words() {
        assert_eq!(
            VaultWarning::KdfBelowRecommended { iterations: 5000 }.to_string(),
            "the master password is stretched with PBKDF2 at 5000 iterations, fewer than \
             recommended; raise them in the web vault's security settings"
        );
        assert_eq!(
            VaultWarning::KdfChanged.to_string(),
            "the server's key derivation settings changed, and this device now uses them"
        );
        assert_eq!(
            VaultWarning::Other.to_string(),
            "a warning this version of chaveiro does not know"
        );
    }

    #[test]
    fn a_vault_status_carries_the_settings_a_client_follows_only_when_it_has_them() {
        let configured = VaultStatus {
            configured_email: Some("ana@example.com".into()),
            cli_gate: Some("confirm".into()),
            clipboard_clear_seconds: Some(45),
            ..sample_vault()
        };
        let line = serde_json::to_string(&configured).unwrap();
        assert!(
            line.ends_with(
                "\"ssh_keys\":2,\"configured_email\":\"ana@example.com\",\
                 \"cli_gate\":\"confirm\",\"clipboard_clear_seconds\":45}"
            ),
            "received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), configured);

        // An older daemon says none of them.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
        let read: VaultStatus = serde_json::from_str(old).unwrap();
        assert_eq!(
            (read.configured_email, read.cli_gate, read.clipboard_clear_seconds),
            (None, None, None)
        );
    }

    #[test]
    fn the_refusal_of_what_a_source_cannot_do_has_one_wording_and_a_reason_for_programs() {
        let refusal = |operation: SourceOperation| {
            let refusal = operation.refusal("~/work.kdbx", VaultKind::Keepass);
            assert_eq!(refusal.code, ErrorCode::NotAllowed);
            assert_eq!(
                refusal.message,
                operation.refusal_message("~/work.kdbx", VaultKind::Keepass)
            );
            (refusal.reason.unwrap(), refusal.message)
        };
        let kind = "received: a KeePass database file";
        let on_a_server = "(vault ~/work.kdbx): expected a vault with an account on a server";
        assert_eq!(
            refusal(SourceOperation::LogIn),
            ("unsupported-by-vault".to_owned(), format!("{on_a_server} to log in | {kind}"))
        );
        assert_eq!(
            refusal(SourceOperation::LogOut),
            ("unsupported-by-vault".to_owned(), format!("{on_a_server} to log out | {kind}"))
        );
        assert_eq!(
            refusal(SourceOperation::Sync),
            (
                "unsupported-by-vault".to_owned(),
                format!(
                    "(vault ~/work.kdbx): expected a vault with a newer copy elsewhere to sync \
                     | {kind}"
                )
            )
        );
        assert_eq!(
            refusal(SourceOperation::Write),
            (
                "read-only-vault".to_owned(),
                format!(
                    "(vault ~/work.kdbx): expected a vault chaveiro changes to write to it | \
                     {kind}"
                )
            )
        );
        assert_eq!(
            refusal(SourceOperation::TurnQuickUnlockOn),
            (
                "unsupported-by-vault".to_owned(),
                format!(
                    "(vault ~/work.kdbx): expected a vault that seals its key under a system \
                     credential to turn quick unlock on | {kind}"
                )
            )
        );
        assert_eq!(
            refusal(SourceOperation::ChangeKey),
            (
                "unsupported-by-vault".to_owned(),
                format!(
                    "(vault ~/work.kdbx): expected a KeePass database to change its master key \
                     | {kind}"
                )
            )
        );
    }

    #[test]
    fn a_vault_status_says_how_fresh_the_copy_is_only_when_it_knows() {
        let fresh = VaultStatus {
            synced_seconds_ago: Some(90),
            sync_problem: Some("offline".into()),
            ..sample_vault()
        };
        let line = serde_json::to_string(&fresh).unwrap();
        assert!(
            line.ends_with(
                "\"ssh_keys\":2,\"synced_seconds_ago\":90,\"sync_problem\":\"offline\"}"
            ),
            "received: {line}"
        );
        assert_eq!(serde_json::from_str::<VaultStatus>(&line).unwrap(), fresh);

        // An older daemon says neither.
        let old = "{\"server\":\"https://vault.example.com\",\"state\":\"locked\",\"ssh_keys\":2}";
        let read: VaultStatus = serde_json::from_str(old).unwrap();
        assert_eq!((read.synced_seconds_ago, read.sync_problem), (None, None));
    }

    fn sample_browser_proof() -> BrowserProof {
        BrowserProof { public_key: "BAAA".into(), signature: "AAAA".into() }
    }

    fn sample_browser_profile() -> BrowserProfile {
        BrowserProfile {
            name: "Firefox (Personal)".into(),
            fingerprint: "SHA256:abc".into(),
            paired_at: 1_790_000_000,
        }
    }

    fn sample_key() -> SshKey {
        SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            public_key: "ssh-ed25519 AAAA work".into(),
            source: SshKeySource::File,
            state: SshKeyState::Unlocked { remaining_seconds: Some(120) },
            passphrase: Some(true),
            policy: SshKeyPolicy {
                gate: "confirm".into(),
                retain: "8h".into(),
                max_retain: "session".into(),
                relock_on: vec!["screen-lock".into()],
                origins: vec!["local".into(), "forwarded:[bastion]:2222".into()],
                gui_only: false,
                burst: true,
                sign_session: "off".to_owned(),
            },
            policy_edit: None,
            certificate: None,
        }
    }

    #[test]
    fn a_key_says_whether_its_policy_can_be_edited_and_an_old_daemon_says_nothing() {
        let editable = SshKey {
            policy_edit: Some(SshKeyPolicyEdit {
                ceiling: Some(sample_key().policy),
                blocked: Some("unlock the vault first".into()),
            }),
            ..sample_key()
        };
        let line = serde_json::to_string(&editable).unwrap();
        assert!(line.contains(r#""policy_edit":{"ceiling":{"gate":"confirm""#), "received: {line}");
        assert_eq!(serde_json::from_str::<SshKey>(&line).unwrap(), editable);

        let older = serde_json::to_string(&sample_key()).unwrap();
        assert!(
            !older.contains("policy_edit"),
            "(no editing): expected no field | received: {older}"
        );
        assert_eq!(serde_json::from_str::<SshKey>(&older).unwrap().policy_edit, None);
    }

    fn sample_certificate(
        state: SshKeyCertificateState,
        valid_before: Option<u64>,
    ) -> SshKeyCertificate {
        SshKeyCertificate {
            state,
            problem: None,
            details: Some(SshKeyCertificateDetails {
                key_id: "alice@example.com".into(),
                serial: 7,
                principals: vec!["alice".into(), "deploy".into()],
                valid_after: 1_000,
                valid_before,
                authority: "SHA256:authority".into(),
            }),
        }
    }

    #[test]
    fn a_key_with_a_certificate_round_trips_and_one_without_writes_no_field() {
        let certified = SshKey {
            certificate: Some(sample_certificate(SshKeyCertificateState::Offered, Some(5_000))),
            ..sample_key()
        };
        let line = serde_json::to_string(&certified).unwrap();
        assert!(
            line.contains(r#""certificate":{"state":"offered","details":{"key_id":"alice@example.com","serial":7,"principals":["alice","deploy"],"valid_after":1000,"valid_before":5000,"authority":"SHA256:authority"}}"#),
            "(wire form of a key with a certificate) | received: {line}"
        );
        assert_eq!(serde_json::from_str::<SshKey>(&line).unwrap(), certified);

        let plain = serde_json::to_string(&sample_key()).unwrap();
        assert!(
            !plain.contains("certificate"),
            "(key with none): expected no field | received: {plain}"
        );
        assert_eq!(serde_json::from_str::<SshKey>(&plain).unwrap().certificate, None);
    }

    #[test]
    fn a_certificate_state_from_a_newer_daemon_reads_as_other() {
        let read: SshKeyCertificate =
            serde_json::from_str(r#"{"state":"revoked","problem":"p"}"#).unwrap();
        assert_eq!(read.state, SshKeyCertificateState::Other, "received: {read:?}");
        for (state, word) in [
            (SshKeyCertificateState::NotYetValid, "not-yet-valid"),
            (SshKeyCertificateState::Unusable, "unusable"),
            (SshKeyCertificateState::Expired, "expired"),
        ] {
            assert_eq!(serde_json::to_string(&state).unwrap(), format!("\"{word}\""));
        }
    }

    #[test]
    fn a_certificate_warns_a_day_before_its_end_and_never_without_one() {
        let day = CERTIFICATE_EXPIRY_WARNING_SECONDS;
        let at = |valid_before| sample_certificate(SshKeyCertificateState::Offered, valid_before);
        assert!(at(Some(10_000 + day)).ends_within(10_000, day), "(exactly a day left)");
        assert!(!at(Some(10_001 + day)).ends_within(10_000, day), "(a day and a second left)");
        assert!(!at(None).ends_within(10_000, day), "(no end)");
        let expired = sample_certificate(SshKeyCertificateState::Expired, Some(5_000));
        assert!(!expired.ends_within(10_000, day), "(expired: the state says it, not the warning)");
    }

    #[test]
    fn a_policy_edit_and_its_answer_have_a_stable_wire_form() {
        let request = Request::SshSetPolicy { key: "work".into(), policy: sample_key().policy };
        let mut line = Vec::new();
        write_request(&mut line, &request).unwrap();
        let line = String::from_utf8(line).unwrap();
        assert!(
            line.starts_with(r#"{"version":1,"request":"ssh-set-policy","key":"work","policy":{"gate":"confirm","#),
            "received: {line}"
        );
        let answer = Response::SshPolicySet {
            key: Box::new(sample_key()),
            changes: vec!["gate confirm → none".into()],
        };
        let mut written = Vec::new();
        write_response(&mut written, &answer).unwrap();
        let read: Option<Response> = read_response(&mut written.as_slice()).unwrap();
        assert_eq!(read, Some(answer));
    }

    #[test]
    fn a_key_says_whether_a_passphrase_protects_it_and_an_old_daemon_says_nothing() {
        let line = serde_json::to_string(&sample_key()).unwrap();
        assert!(line.contains(r#""passphrase":true"#), "received: {line}");
        let older = line.replace(r#""passphrase":true,"#, "");
        assert_ne!(older, line, "(older line): expected the field removed from {line}");
        let read: SshKey = serde_json::from_str(&older).unwrap();
        assert_eq!(read.passphrase, None);
    }

    fn sample_status() -> DaemonStatus {
        DaemonStatus {
            version: "0.1.0".into(),
            pid: 4242,
            started: "2026-12-07T09:12:00.000Z".into(),
            uptime_seconds: 3600,
            config_file: "/home/ana/.config/chaveiro/config.toml".into(),
            agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
            identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
            wsl_endpoint: None,
            wsl_listeners: Vec::new(),
            prompter: "/usr/bin/chaveiro-prompt".into(),
            prompter_available: true,
            keys: 2,
            unlocked_keys: 1,
            hardening: vec!["not_dumpable".into()],
            sealing: Some("CryptProtectMemory".into()),
            helpers_readable: Some(true),
            update_installed: false,
            update_available: None,
            update_install: None,
            window_shortcut: None,
            window_auto_type: false,
            vault: Some(sample_vault()),
            vaults: Vec::new(),
            credential_store: Some("Secret Service, collection \"Login\"".into()),
            configuration: Some(ConfigurationStatus {
                explanation: None,
                verified: true,
                detail: "verified against the baseline at the first unlock".into(),
            }),
            machine: vec![MachineNote {
                explanation: None,
                setting: "ptrace-restriction".into(),
                state: "off".into(),
                exposes: true,
                detail: "ptrace_scope 0".into(),
            }],
            problems: vec![Problem {
                explanation: None,
                kind: Some(ProblemKind::Key),
                subject: "old".into(),
                message: "no such file".into(),
            }],
            capabilities: Some(capabilities()),
            sign_sessions: Vec::new(),
        }
    }

    #[test]
    fn the_sealing_backend_is_read_back_and_an_old_daemon_says_nothing() {
        let line = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            line.contains(r#""sealing":"CryptProtectMemory""#),
            "(status json): expected the sealing backend | received: {line}"
        );
        let without =
            serde_json::to_string(&DaemonStatus { sealing: None, ..sample_status() }).unwrap();
        assert!(
            !without.contains("sealing"),
            "(status json): expected no sealing field for None | received: {without}"
        );
        let read: DaemonStatus = serde_json::from_str(&without).unwrap();
        assert_eq!(read.sealing, None);
    }

    #[test]
    fn wsl_listeners_are_read_back_and_an_old_daemon_sends_none() {
        let with = DaemonStatus {
            wsl_listeners: vec![
                WslListener {
                    distribution: Some("Ubuntu".into()),
                    version: Some("0.5.0".into()),
                    compatibility: WslCompatibility::Compatible,
                },
                WslListener {
                    distribution: None,
                    version: None,
                    compatibility: WslCompatibility::Unknown,
                },
            ],
            ..sample_status()
        };
        let line = serde_json::to_string(&with).unwrap();
        assert!(
            line.contains(
                r#""wsl_listeners":[{"distribution":"Ubuntu","version":"0.5.0","compatibility":"compatible"},{"compatibility":"unknown"}]"#
            ),
            "(status json): expected the listeners | received: {line}"
        );
        assert_eq!(serde_json::from_str::<DaemonStatus>(&line).unwrap(), with);
        let none = serde_json::to_string(&sample_status()).unwrap();
        assert!(!none.contains("wsl_listeners"), "(no listener): received: {none}");
        assert!(serde_json::from_str::<DaemonStatus>(&none).unwrap().wsl_listeners.is_empty());
    }

    #[test]
    fn a_compatibility_from_a_newer_daemon_reads_as_other() {
        let read: WslListener =
            serde_json::from_str(r#"{"compatibility":"a-state-from-later"}"#).unwrap();
        assert_eq!(read.compatibility, WslCompatibility::Other);
    }

    #[test]
    fn machine_notes_are_read_back_and_an_old_daemon_sends_none() {
        let line = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            line.contains(
                r#""machine":[{"setting":"ptrace-restriction","state":"off","exposes":true,"detail":"ptrace_scope 0"}]"#
            ),
            "(status json): expected the machine notes | received: {line}"
        );
        let mut older = serde_json::to_value(sample_status()).unwrap();
        older.as_object_mut().unwrap().remove("machine");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert!(read.machine.is_empty(), "(older daemon): expected no notes | received: {read:?}");
        let none = DaemonStatus { machine: Vec::new(), ..sample_status() };
        assert!(!serde_json::to_string(&none).unwrap().contains("machine"));
    }

    #[test]
    fn the_configuration_standing_is_read_back_and_an_old_daemon_says_nothing() {
        let line = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            line.contains(r#""configuration":{"verified":true,"detail":"verified against"#),
            "(status json): expected the configuration standing | received: {line}"
        );
        let without =
            serde_json::to_string(&DaemonStatus { configuration: None, ..sample_status() })
                .unwrap();
        assert!(
            !without.contains("configuration"),
            "(status json): expected no configuration field for None | received: {without}"
        );
        let read: DaemonStatus = serde_json::from_str(&without).unwrap();
        assert_eq!(read.configuration, None);
    }

    #[test]
    fn a_problem_round_trips_with_its_kind_in_words() {
        let kinds = [
            (ProblemKind::Key, "key"),
            (ProblemKind::Vault, "vault"),
            (ProblemKind::Agent, "agent"),
            (ProblemKind::Certificate, "certificate"),
            (ProblemKind::Hardening, "hardening"),
            (ProblemKind::Helper, "helper"),
            (ProblemKind::Configuration, "configuration"),
        ];
        for (kind, word) in kinds {
            let problem = Problem {
                explanation: None,
                kind: Some(kind),
                subject: "s".into(),
                message: "m".into(),
            };
            let json = serde_json::to_string(&problem).unwrap();
            assert_eq!(
                json,
                format!(r#"{{"kind":"{word}","subject":"s","message":"m"}}"#),
                "(problem of kind {kind:?})"
            );
            assert_eq!(serde_json::from_str::<Problem>(&json).unwrap(), problem);
        }
        // Whatever name a key has, the kind is what tells it from a notice.
        let notice = Problem {
            explanation: None,
            kind: Some(ProblemKind::Hardening),
            subject: "hardening".into(),
            message: "m".into(),
        };
        let key = Problem { kind: Some(ProblemKind::Key), ..notice.clone() };
        assert_ne!(notice, key, "(subject \"hardening\"): expected the kind to tell them apart");
    }

    #[test]
    fn a_problem_from_an_older_daemon_has_no_kind_and_none_is_written_back() {
        let older = r#"{"subject":"work","message":"gone"}"#;
        let read: Problem = serde_json::from_str(older).unwrap();
        assert_eq!(
            read,
            Problem {
                explanation: None,
                kind: None,
                subject: "work".into(),
                message: "gone".into()
            }
        );
        assert_eq!(serde_json::to_string(&read).unwrap(), older);
    }

    #[test]
    fn a_kind_from_a_newer_daemon_reads_as_other_and_is_no_key() {
        let newer = r#"{"kind":"network","subject":"proxy","message":"m"}"#;
        let read: Problem = serde_json::from_str(newer).unwrap();
        assert_eq!(read.kind, Some(ProblemKind::Other), "received: {read:?}");
    }

    /// A problem as a reader from before [`Problem::kind`] declares it: two fields, and
    /// the unknown ones ignored like every struct of this crate does.
    #[derive(Debug, PartialEq, Eq, Deserialize)]
    struct ProblemBeforeKind {
        subject: String,
        message: String,
    }

    #[test]
    fn a_reader_from_before_the_kind_parses_a_status_that_carries_it() {
        let json = serde_json::to_string(&Response::Status(Box::new(sample_status()))).unwrap();
        assert!(json.contains(r#""kind":"key""#), "(new status): expected a kind in {json}");

        let mut status: serde_json::Value = serde_json::from_str(&json).unwrap();
        let problems = status["problems"].take();
        let read: Vec<ProblemBeforeKind> = serde_json::from_value(problems).unwrap();
        assert_eq!(
            read,
            [ProblemBeforeKind { subject: "old".into(), message: "no such file".into() }]
        );
        // The same line read as a whole by the daemon's own types: nothing else is touched.
        assert!(serde_json::from_str::<Response>(&json).is_ok());
    }

    #[test]
    fn a_shared_create_names_its_collections_and_the_items_type() {
        let request = Request::VaultCreateInCollections {
            organization: "Acme".into(),
            collections: vec!["Shared".into(), "col-2".into()],
            item: VaultNewItem::Note(VaultNote { name: "Wifi".into(), ..VaultNote::default() }),
        };
        let line = "{\"version\":1,\"request\":\"vault-create-in-collections\",\
             \"organization\":\"Acme\",\"collections\":[\"Shared\",\"col-2\"],\
             \"item\":{\"type\":\"note\",\"name\":\"Wifi\"}}\n";
        assert_eq!(request_line(&request), line, "(wire form): expected the item tagged by type");
        let read = read_request(&mut line.as_bytes()).unwrap().unwrap().unwrap();
        assert_eq!(read.request, request);
    }

    #[test]
    fn the_status_lists_every_request_and_capability_and_an_older_one_lists_none() {
        let listed = capabilities();
        for name in KNOWN_REQUESTS.iter().chain(&capability::ALL) {
            assert!(
                listed.iter().any(|held| held == name),
                "(capabilities): expected {name:?} | received: {listed:?}"
            );
        }
        let json = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            json.ends_with(
                r#""vault-field-kind","vault-import-key-file","vault-field-order","vault-folder","vault-database-cards","vault-names","vault-new-key-folder"]}"#
            ) && json.contains(r#""capabilities":["status","#),
            "received: {json}"
        );
        // A status from a daemon older than the list: nothing is known, nothing is denied.
        let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
        older.as_object_mut().unwrap().remove("capabilities");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert_eq!(read.capabilities, None);
        let none = DaemonStatus { capabilities: None, ..sample_status() };
        assert!(!serde_json::to_string(&none).unwrap().contains("capabilities"));
    }

    #[test]
    fn whether_the_helpers_are_readable_is_left_out_when_not_measured() {
        let json = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            json.contains(r#""helpers_readable":true"#),
            "(measured): expected the field | received: {json}"
        );
        let unmeasured = DaemonStatus { helpers_readable: None, ..sample_status() };
        assert!(
            !serde_json::to_string(&unmeasured).unwrap().contains("helpers_readable"),
            "(not measured): expected no field"
        );
        // A status from a daemon older than the field reads as not measured.
        let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
        older.as_object_mut().unwrap().remove("helpers_readable");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert_eq!(read.helpers_readable, None);
    }

    #[test]
    fn an_installed_update_is_left_out_unless_there_is_one() {
        let json = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            !json.contains("update_installed"),
            "(no update): expected no field | received: {json}"
        );
        let installed = DaemonStatus { update_installed: true, ..sample_status() };
        let json = serde_json::to_string(&installed).unwrap();
        assert!(
            json.contains(r#""update_installed":true"#),
            "(update installed): expected the field | received: {json}"
        );
        let read: DaemonStatus = serde_json::from_str(&json).unwrap();
        assert!(read.update_installed, "(round trip): expected update_installed = true");
        // A status from a daemon older than the field reads as no update.
        let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
        older.as_object_mut().unwrap().remove("update_installed");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert!(!read.update_installed, "(older daemon): expected update_installed = false");
    }

    #[test]
    fn an_available_update_is_left_out_unless_there_is_one() {
        let json = serde_json::to_string(&sample_status()).unwrap();
        assert!(
            !json.contains("update_available"),
            "(no update): expected no field | received: {json}"
        );
        let found = DaemonStatus { update_available: Some("0.2.0".into()), ..sample_status() };
        let json = serde_json::to_string(&found).unwrap();
        assert!(
            json.contains(r#""update_available":"0.2.0""#),
            "(update found): expected the field | received: {json}"
        );
        let read: DaemonStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(read.update_available.as_deref(), Some("0.2.0"), "(round trip)");
        // A status from a daemon older than the field reads as no update.
        let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
        older.as_object_mut().unwrap().remove("update_available");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert_eq!(read.update_available, None, "(older daemon)");
    }

    #[test]
    fn the_approved_update_install_is_left_out_of_an_older_daemons_status() {
        let json = serde_json::to_string(&sample_status()).unwrap();
        assert!(!json.contains("update_install"), "(no setting): expected no field | {json}");
        let said = DaemonStatus { update_install: Some("when-locked".into()), ..sample_status() };
        let json = serde_json::to_string(&said).unwrap();
        assert!(
            json.contains(r#""update_install":"when-locked""#),
            "(setting given): expected the field | received: {json}"
        );
        let read: DaemonStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(read.update_install.as_deref(), Some("when-locked"), "(round trip)");
        let mut older: serde_json::Value = serde_json::from_str(&json).unwrap();
        older.as_object_mut().unwrap().remove("update_install");
        let read: DaemonStatus = serde_json::from_value(older).unwrap();
        assert_eq!(read.update_install, None, "(older daemon): expected none, not a default");
    }

    fn sample_settings_changes() -> KeepassSettingsChanges {
        KeepassSettingsChanges {
            name: Some("Home".into()),
            cipher: Some("chacha20".into()),
            kdf: Some("argon2id".into()),
            kdf_memory_kib: Some(128 * 1024),
            kdf_iterations: Some(12),
            kdf_parallelism: Some(4),
            recycle_bin: Some(false),
            history_max_items: Some(-1),
            ..KeepassSettingsChanges::default()
        }
    }

    fn sample_keepass_settings() -> KeepassSettings {
        KeepassSettings {
            path: "/home/ana/vault.kdbx".into(),
            format: "KDBX 4.0".into(),
            name: "Home".into(),
            description: String::new(),
            cipher: "aes256".into(),
            compression: "gzip".into(),
            key_derivation: "Argon2id, 64 MiB, 10 iterations, parallelism 2".into(),
            kdf: "argon2id".into(),
            kdf_memory_kib: Some(64 * 1024),
            kdf_iterations: Some(10),
            kdf_parallelism: Some(2),
            kdf_rounds: None,
            recycle_bin: true,
            recycle_bin_group: Some("Recycle Bin".into()),
            history_max_items: 10,
            history_max_size: 6_291_456,
        }
    }

    fn sample_quick_unlock() -> VaultQuickUnlock {
        VaultQuickUnlock {
            enabled: true,
            unusable: None,
            unavailable: None,
            expires_in_seconds: Some(3600),
            needs_password_first: false,
            max_age_seconds: 1_209_600,
            login_password: false,
            key_login_password: None,
            warning: vec!["Your Windows PIN also unlocks the vault.".into()],
        }
    }

    #[test]
    fn the_login_password_of_quick_unlock_is_left_out_while_off_and_read_back() {
        let mut line = Vec::new();
        let on = VaultQuickUnlock {
            login_password: true,
            key_login_password: Some(false),
            ..sample_quick_unlock()
        };
        write_response(&mut line, &Response::VaultQuickUnlock(on.clone())).unwrap();
        let written = String::from_utf8(line).unwrap();
        assert!(
            written.contains("\"login_password\":true,\"key_login_password\":false,"),
            "(wire form): expected both fields | received: {written}"
        );
        assert_eq!(
            serde_json::from_str::<Response>(&written).unwrap(),
            Response::VaultQuickUnlock(on)
        );
        // A daemon older than the setting sends neither field: off, no key variant.
        let older = "{\"response\":\"vault-quick-unlock\",\"enabled\":true,\
                     \"max_age_seconds\":60,\"warning\":[]}";
        let Response::VaultQuickUnlock(held) = serde_json::from_str::<Response>(older).unwrap()
        else {
            panic!("(older daemon's answer): expected a quick unlock answer");
        };
        assert!(!held.login_password && held.key_login_password.is_none(), "received: {held:?}");
    }

    #[test]
    fn the_quick_unlock_answer_has_a_stable_wire_form() {
        let mut line = Vec::new();
        write_response(&mut line, &Response::VaultQuickUnlock(sample_quick_unlock())).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault-quick-unlock\",\"enabled\":true,\"expires_in_seconds\":3600,\
             \"max_age_seconds\":1209600,\"warning\":[\"Your Windows PIN also unlocks the \
             vault.\"]}\n"
        );
        assert_eq!(
            request_line(&Request::VaultQuickUnlockEnable),
            "{\"version\":1,\"request\":\"vault-quick-unlock-enable\"}\n"
        );
    }

    fn every_response() -> Vec<Response> {
        vec![
            Response::Status(Box::new(sample_status())),
            Response::SshKeys { keys: vec![sample_key()] },
            Response::SshLocked { locked: 2 },
            Response::SshUnlocked {
                key: "work".into(),
                already: false,
                remaining_seconds: Some(3600),
            },
            Response::SshUnlocked { key: "work".into(), already: true, remaining_seconds: None },
            Response::SshTpmCreated { key: Box::new(sample_key()), pin: true },
            Response::SshTpmCreated { key: Box::new(sample_key()), pin: false },
            Response::BrowserChallenge { challenge: "AAAA".into() },
            Response::BrowserPaired(sample_browser_profile()),
            Response::BrowserLogins {
                logins: vec![
                    BrowserLogin {
                        id: "item-2".into(),
                        name: "Mail".into(),
                        username: Some("ana".into()),
                    },
                    BrowserLogin { id: "item-3".into(), name: "Wiki".into(), username: None },
                ],
            },
            Response::BrowserProfiles { profiles: vec![sample_browser_profile()], verified: true },
            Response::BrowserRevoked(sample_browser_profile()),
            Response::SshTpmDeleted {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                kept_key_name: None,
            },
            Response::SshTpmDeleted {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                kept_key_name: Some("chaveiro-ssh-ana-work".into()),
            },
            Response::SshEnclaveCreated {
                key: Box::new(sample_key()),
                access: SshEnclaveAccess::Biometry,
            },
            Response::SshEnclaveDeleted { name: "work".into(), fingerprint: "SHA256:abc".into() },
            Response::SshKeyAdded {
                key: Box::new(sample_key()),
                config_file: "/home/ana/.config/chaveiro/config.toml".into(),
            },
            Response::SshEntryRemoved { name: "work".into(), path: "~/.ssh/id_ed25519".into() },
            Response::Reloaded { keys: 3, problems: Vec::new() },
            Response::AuditTail {
                records: vec![AuditRecord {
                    time: "2026-12-07T17:09:14.123Z".into(),
                    event: AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed),
                }],
            },
            Response::AuditChain { breaks: Vec::new() },
            Response::AuditChain {
                breaks: vec![AuditChainBreak {
                    file: "audit.jsonl".into(),
                    line: Some(3),
                    problem: AuditChainProblem::Mismatch,
                    expected: "ab".into(),
                    found: Some("cd".into()),
                }],
            },
            Response::Vault(sample_vault()),
            Response::Vault(VaultStatus {
                state: VaultState::LoggedOut,
                account: None,
                reason: Some("the server ended the session".into()),
                ssh_keys: 0,
                ..sample_vault()
            }),
            Response::VaultItems { items: vec![sample_item()] },
            Response::VaultItems { items: Vec::new() },
            Response::VaultFolders { folders: Vec::new() },
            Response::VaultFolders {
                folders: vec![
                    VaultFolder { path: "Work".into(), items: 3, trashed: false },
                    VaultFolder { path: "Old".into(), items: 0, trashed: true },
                ],
            },
            Response::VaultFolderWritten(VaultFolderWritten {
                folder: "Work/Bank".into(),
                now_at: Some("Money".into()),
                items: 2,
                deleted_for_good: false,
                items_kept: false,
                sync_problem: None,
            }),
            Response::VaultFolderWritten(VaultFolderWritten {
                folder: "Work/Bank".into(),
                now_at: None,
                items: 2,
                deleted_for_good: true,
                items_kept: false,
                sync_problem: Some("the file changed on disk".into()),
            }),
            Response::VaultTrashEmptied(VaultTrashEmptied {
                items: 4,
                folders: 1,
                sync_problem: None,
                left: 0,
            }),
            Response::VaultTrashEmptied(VaultTrashEmptied {
                items: 0,
                folders: 2,
                sync_problem: Some("the file changed on disk".into()),
                left: 0,
            }),
            Response::VaultHistory(VaultHistory {
                id: "0a0a".into(),
                item: "GitHub".into(),
                versions: vec![
                    VaultHistoryVersion {
                        number: 1,
                        saved: Some("2026-12-01T10:00:00.000Z".into()),
                        differs: vec![
                            VaultHistoryField::Password,
                            VaultHistoryField::Custom { name: "Pin".into() },
                        ],
                    },
                    VaultHistoryVersion { number: 2, saved: None, differs: Vec::new() },
                ],
            }),
            Response::VaultHistoryWritten(VaultHistoryWritten {
                item: "GitHub".into(),
                number: Some(2),
                removed: 0,
                versions: 3,
                sync_problem: None,
            }),
            Response::VaultHistoryWritten(VaultHistoryWritten {
                item: "GitHub".into(),
                number: None,
                removed: 2,
                versions: 0,
                sync_problem: Some("the file changed on disk".into()),
            }),
            Response::VaultKeepassSettings(sample_keepass_settings()),
            Response::VaultKeepassSettingsChanged(KeepassSettingsChanged {
                changed: vec!["key-derivation".into(), "history-max-items".into()],
                settings: sample_keepass_settings(),
                prunes_history: true,
                sync_problem: None,
            }),
            Response::KeepassCreated(KeepassCreated {
                path: "/home/ana/vault.kdbx".into(),
                key_file: Some("/home/ana/vault.keyx".into()),
                key_file_created: true,
                key_derivation: "Argon2id".into(),
            }),
            Response::KeepassKeyChanged(KeepassKeyChanged {
                path: "/home/ana/vault.kdbx".into(),
                password_changed: false,
                key_file: Some("/home/ana/new.keyx".into()),
                key_file_changed: true,
                key_file_created: true,
                quick_unlock_turned_off: false,
                vault_locked: true,
                old_copies: Some("/home/ana/.local/state/chaveiro/keepass-backups/vault".into()),
            }),
            Response::VaultSourceApproved(VaultSourceApproved {
                approved: vec![ApprovedVaultSource {
                    vault: "work".into(),
                    source: "https://vault.example.com as ana@example.com".into(),
                }],
                recorded: true,
            }),
            Response::VaultField(sample_field()),
            Response::VaultQuickUnlock(sample_quick_unlock()),
            Response::VaultQuickUnlock(VaultQuickUnlock {
                enabled: false,
                unavailable: Some("not supported on this system yet".into()),
                expires_in_seconds: None,
                ..sample_quick_unlock()
            }),
            Response::VaultQuickUnlock(VaultQuickUnlock {
                login_password: true,
                key_login_password: Some(true),
                ..sample_quick_unlock()
            }),
            Response::Stopping,
            Response::Watching { window: false },
            Response::Watching { window: true },
            Response::WindowOpened { already: false },
            Response::WindowOpened { already: true },
            Response::WindowReplaced,
            Response::Error(ControlError::new(ErrorCode::UnknownKey, "no key named x")),
            Response::Error(
                ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied"),
            ),
        ]
    }

    #[test]
    fn a_refusal_carries_its_reason_only_when_it_has_one() {
        let mut line = Vec::new();
        let denied = ControlError::new(ErrorCode::NotApproved, "denied").with_reason("user-denied");
        write_response(&mut line, &Response::Error(denied)).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"error\",\"code\":\"not-approved\",\"message\":\"denied\",\
             \"reason\":\"user-denied\"}\n"
        );
        let mut line = Vec::new();
        let plain = ControlError::new(ErrorCode::Failed, "broken");
        write_response(&mut line, &Response::Error(plain)).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"error\",\"code\":\"failed\",\"message\":\"broken\"}\n"
        );
        // From a daemon older than the field.
        let older: Response =
            serde_json::from_str(r#"{"response":"error","code":"not-approved","message":"no"}"#)
                .unwrap();
        assert_eq!(older, Response::Error(ControlError::new(ErrorCode::NotApproved, "no")));
    }

    #[test]
    fn a_vault_status_has_a_stable_wire_form() {
        let mut line = Vec::new();
        write_response(&mut line, &Response::Vault(sample_vault())).unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "{\"response\":\"vault\",\"server\":\"https://vault.example.com\",\
             \"kind\":\"bitwarden\",\"supports\":{\"login\":true,\"sync\":true,\"write\":true,\
             \"quick_unlock\":true},\"state\":\"locked\",\"account\":\"ana@example.com\",\
             \"login_required\":false,\"ssh_keys\":2}\n"
        );
    }

    #[test]
    fn a_status_from_a_daemon_without_a_vault_reads_as_none() {
        let mut status = serde_json::to_value(sample_status()).unwrap();
        status.as_object_mut().unwrap().remove("vault");
        let read: DaemonStatus = serde_json::from_value(status).unwrap();
        assert_eq!(read.vault, None);
    }

    #[test]
    fn a_status_from_a_daemon_older_than_the_credential_store_reads_as_none() {
        let mut status = serde_json::to_value(sample_status()).unwrap();
        assert_eq!(status["credential_store"], "Secret Service, collection \"Login\"");
        status.as_object_mut().unwrap().remove("credential_store");
        let read: DaemonStatus = serde_json::from_value(status).unwrap();
        assert_eq!(read.credential_store, None);
        // And a status without one does not write the key.
        let without = DaemonStatus { credential_store: None, ..sample_status() };
        assert!(!serde_json::to_string(&without).unwrap().contains("credential_store"));
    }

    fn request_line(request: &Request) -> String {
        let mut line = Vec::new();
        write_request(&mut line, request).unwrap();
        String::from_utf8(line).unwrap()
    }

    #[test]
    fn requests_have_a_stable_wire_form() {
        assert_eq!(request_line(&Request::Status), "{\"version\":1,\"request\":\"status\"}\n");
        assert_eq!(
            request_line(&Request::SshLock { key: Some("work".into()) }),
            "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n"
        );
        assert_eq!(
            request_line(&Request::SshLock { key: None }),
            "{\"version\":1,\"request\":\"ssh-lock\"}\n"
        );
        assert_eq!(
            request_line(&Request::AuditTail { limit: 5 }),
            "{\"version\":1,\"request\":\"audit-tail\",\"limit\":5}\n"
        );
        assert_eq!(
            request_line(&Request::AuditVerify),
            "{\"version\":1,\"request\":\"audit-verify\"}\n"
        );
        assert_eq!(
            request_line(&Request::SshUnlock { key: "work".into(), keep_for: Some("1h".into()) }),
            "{\"version\":1,\"request\":\"ssh-unlock\",\"key\":\"work\",\"for\":\"1h\"}\n"
        );
        let mut line = Vec::new();
        let unlocked =
            Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
        write_response(&mut line, &unlocked).unwrap();
        assert_eq!(line, b"{\"response\":\"ssh-unlocked\",\"key\":\"work\"}\n");
    }

    /// Clients and daemons of other versions read these names, and a record names the
    /// vault only for a request about one.
    #[test]
    fn every_request_keeps_its_wire_name_and_scope() {
        use RequestScope::{Agent, Vault};
        let pinned = [
            ("status", Agent),
            ("ssh-keys", Agent),
            ("ssh-lock", Agent),
            ("ssh-unlock", Agent),
            ("ssh-set-policy", Agent),
            ("ssh-tpm-create", Agent),
            ("ssh-tpm-delete", Agent),
            ("ssh-enclave-create", Agent),
            ("ssh-add", Agent),
            ("reload", Agent),
            ("settings", Agent),
            ("settings-set", Agent),
            ("audit-tail", Agent),
            ("audit-verify", Agent),
            ("vault-status", Vault),
            ("vault-unlock", Vault),
            ("vault-lock", Vault),
            ("vault-login", Vault),
            ("vault-login-api-key", Vault),
            ("vault-login-sso", Vault),
            ("vault-logout", Vault),
            ("vault-sync", Vault),
            ("vault-quick-unlock-status", Vault),
            ("vault-quick-unlock-enable", Vault),
            ("vault-quick-unlock-disable", Vault),
            ("vault-items", Vault),
            ("vault-search", Vault),
            ("vault-get", Vault),
            ("vault-run", Vault),
            ("vault-credential", Vault),
            ("vault-create-login", Vault),
            ("vault-edit-login", Vault),
            ("vault-trash", Vault),
            ("vault-create-ssh-key", Vault),
            ("vault-edit-ssh-key", Vault),
            ("vault-create-note", Vault),
            ("vault-edit-note", Vault),
            ("vault-create-card", Vault),
            ("vault-edit-card", Vault),
            ("vault-create-identity", Vault),
            ("vault-edit-identity", Vault),
            ("vault-restore", Vault),
            ("vault-trashed", Vault),
            ("vault-generate-password", Agent),
            ("vault-keepass-create", Agent),
            ("vault-setup", Agent),
            ("vault-keepass-change-key", Vault),
            ("vault-import", Vault),
            ("vault-export", Vault),
            ("vault-move", Vault),
            ("vault-merge-preview", Vault),
            ("vault-folders", Vault),
            ("vault-folder-create", Vault),
            ("vault-folder-rename", Vault),
            ("vault-folder-move", Vault),
            ("vault-folder-remove", Vault),
            ("vault-folder-restore", Vault),
            ("vault-approve-source", Vault),
            ("vault-trash-empty", Vault),
            ("vault-history", Vault),
            ("vault-history-password", Vault),
            ("vault-attachment-get", Vault),
            ("vault-history-restore", Vault),
            ("vault-history-remove", Vault),
            ("vault-keepass-settings", Vault),
            ("vault-keepass-settings-set", Vault),
            ("vault-delete", Vault),
            ("vault-collections", Vault),
            ("vault-create-in-collections", Vault),
            ("browser-challenge", Agent),
            ("browser-pair", Vault),
            ("browser-logins", Vault),
            ("browser-fill", Vault),
            ("browser-profiles", Vault),
            ("browser-revoke", Vault),
            ("stop", Agent),
            ("watch", Agent),
            ("open-window", Agent),
            ("replace-window", Agent),
        ];
        assert_eq!(KNOWN_REQUESTS, pinned.map(|(name, _)| name), "(known requests)");
        let requests = every_request();
        for (name, scope) in pinned {
            let mut checked = requests.iter().filter(|request| request.name() == name).peekable();
            assert!(checked.peek().is_some(), "({name}): expected a request of this name to check");
            for request in checked {
                let line: serde_json::Value = serde_json::from_str(&request_line(request)).unwrap();
                assert_eq!(
                    line["request"], name,
                    "(wire name): expected {name:?} | received: {line}"
                );
                assert_eq!(request.scope(), scope, "({name}): expected the scope {scope:?}");
            }
        }
    }

    #[test]
    fn every_request_survives_the_wire_and_is_listed_as_known() {
        let requests = every_request();
        let mut wire = Vec::new();
        for request in &requests {
            write_request(&mut wire, request).unwrap();
            assert!(KNOWN_REQUESTS.contains(&request.name()), "request {}", request.name());
        }
        let mut source = Cursor::new(wire);
        for request in requests {
            let read = read_request(&mut source).unwrap();
            assert_eq!(
                read,
                Some(Ok(IncomingRequest {
                    request,
                    terminal: false,
                    terminal_confirm: false,
                    vault: None
                }))
            );
        }
        assert_eq!(read_request(&mut source).unwrap(), None);
    }

    #[test]
    fn every_response_survives_the_wire() {
        for response in every_response() {
            let mut wire = Vec::new();
            write_response(&mut wire, &response).unwrap();
            let read: Response = read_response(&mut Cursor::new(wire)).unwrap().unwrap();
            assert_eq!(read, response);
        }
    }

    #[test]
    fn key_state_sits_beside_the_other_fields_of_a_key() {
        let json = serde_json::to_string(&sample_key()).unwrap();
        assert!(json.contains(r#""state":"unlocked","remaining_seconds":120"#), "received: {json}");
        let locked = SshKey { state: SshKeyState::Locked, ..sample_key() };
        let json = serde_json::to_string(&locked).unwrap();
        assert!(json.contains(r#""state":"locked","passphrase""#), "received: {json}");
        let on_device = SshKey { state: SshKeyState::OnDevice, ..sample_key() };
        let json = serde_json::to_string(&on_device).unwrap();
        assert!(json.contains(r#""state":"on-device""#), "received: {json}");
        let security_key = SshKey { source: SshKeySource::SecurityKey, ..sample_key() };
        let json = serde_json::to_string(&security_key).unwrap();
        assert!(json.contains(r#""source":"security-key""#), "received: {json}");
        assert_eq!(serde_json::from_str::<SshKey>(&json).unwrap(), security_key);
    }

    /// One key of a source or a state made after this build took every key, or the whole
    /// status, away from an older client.
    #[test]
    fn a_source_or_a_state_of_a_newer_daemon_leaves_the_rest_of_the_answer_readable() {
        let known = sample_key();
        let newer =
            SshKey { source: SshKeySource::Other, state: SshKeyState::Other, ..sample_key() };
        let line = serde_json::to_string(&Response::SshKeys { keys: vec![known.clone()] });
        let line = line.unwrap().replace(
            "[{",
            &format!(
                "[{},{{",
                serde_json::to_string(&newer)
                    .unwrap()
                    .replace(r#""source":"other""#, r#""source":"smart-card""#)
                    .replace(r#""state":"other""#, r#""state":"removed","reader":"usb""#)
            ),
        );
        assert!(line.contains("smart-card") && line.contains("removed"), "received: {line}");
        let read: Response = serde_json::from_str(&line).unwrap();
        assert_eq!(read, Response::SshKeys { keys: vec![newer, known] });

        assert_eq!(
            serde_json::from_str::<VaultState>(r#""paused""#).unwrap(),
            VaultState::Locked,
            "(state of a newer daemon): expected it not to read as unlocked"
        );
    }

    #[test]
    fn a_secure_enclave_key_is_a_device_key_with_its_own_source_word_and_access_words() {
        let enclave = SshKey { source: SshKeySource::SecureEnclave, ..sample_key() };
        let json = serde_json::to_string(&enclave).unwrap();
        assert!(json.contains(r#""source":"secure-enclave""#), "received: {json}");
        assert_eq!(serde_json::from_str::<SshKey>(&json).unwrap(), enclave);
        assert!(SshKeySource::SecureEnclave.is_device(), "(secure-enclave): expected a device key");
        for (access, word) in
            [(SshEnclaveAccess::Presence, "presence"), (SshEnclaveAccess::Biometry, "biometry")]
        {
            assert_eq!(access.as_str(), word);
            assert_eq!(serde_json::to_string(&access).unwrap(), format!("\"{word}\""));
            assert_eq!(
                serde_json::from_str::<SshEnclaveAccess>(&format!("\"{word}\"")).unwrap(),
                access
            );
        }
        assert!(
            serde_json::from_str::<SshEnclaveAccess>("\"unprompted\"").is_err(),
            "(unprompted): expected the wire to refuse the test-only access"
        );
    }

    fn refusal(line: &str) -> ControlError {
        read_request(&mut Cursor::new(format!("{line}\n"))).unwrap().unwrap().unwrap_err()
    }

    #[test]
    fn request_of_another_version_is_refused_naming_both_versions() {
        let error = refusal(r#"{"version":2,"request":"status"}"#);
        assert_eq!(error.code, ErrorCode::UnsupportedVersion);
        assert!(error.message.contains("expected version 1 | received: 2"), "{error}");
        // A newer request the daemon does not know is still a version problem first.
        assert_eq!(
            refusal(r#"{"version":7,"request":"teleport"}"#).code,
            ErrorCode::UnsupportedVersion
        );
        let missing = refusal(r#"{"request":"status"}"#);
        assert!(missing.message.contains("received: none"), "{missing}");
    }

    #[test]
    fn unknown_request_is_refused_naming_the_known_ones() {
        let error = refusal(r#"{"version":1,"request":"teleport"}"#);
        assert_eq!(error.code, ErrorCode::UnknownRequest);
        assert!(error.message.contains("ssh-lock"), "{error}");
        assert!(error.message.contains("received: \"teleport\""), "{error}");
    }

    #[test]
    fn malformed_requests_are_refused_and_the_connection_stays_usable() {
        let lines = "not json\n[1]\n{\"version\":1}\n{\"version\":1,\"request\":\"audit-tail\"}\n{\"version\":1,\"request\":\"status\"}\n";
        let mut source = Cursor::new(lines);
        for _ in 0..4 {
            let error = read_request(&mut source).unwrap().unwrap().unwrap_err();
            assert_eq!(error.code, ErrorCode::Malformed, "{error}");
            assert!(error.message.starts_with("(control request): expected"), "{error}");
        }
        assert_eq!(
            read_request(&mut source).unwrap(),
            Some(Ok(IncomingRequest {
                request: Request::Status,
                terminal: false,
                terminal_confirm: false,
                vault: None
            }))
        );
    }

    #[test]
    fn oversized_and_truncated_lines_are_stream_errors() {
        let oversized = format!("{}\n", "x".repeat(MAX_REQUEST_LENGTH + 1));
        let error = read_request(&mut Cursor::new(oversized)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("at most 65536 bytes"), "{error}");

        let truncated = r#"{"version":1,"req"#;
        let error = read_request(&mut Cursor::new(truncated)).unwrap_err();
        assert!(error.to_string().contains("end of stream after 17 bytes"), "{error}");
    }

    #[test]
    fn line_of_exactly_the_limit_is_read() {
        let line = format!("{}\n", "x".repeat(16));
        let read = read_line(&mut Cursor::new(line), 16, "test").unwrap().unwrap();
        assert_eq!(read.len(), 16);
    }

    #[test]
    fn a_line_of_the_limit_before_its_newline_is_read_and_one_byte_more_is_refused() {
        for limit in [MAX_REQUEST_LENGTH, MAX_RESPONSE_LENGTH] {
            for (content, accepted) in [(limit, true), (limit + 1, false)] {
                let text = format!("{}\n", "x".repeat(content));
                // In one piece and in pieces: the limit is the line's, not a read's.
                for chunk in [text.len(), 8 * 1024] {
                    let mut source = io::BufReader::with_capacity(chunk, text.as_bytes());
                    match read_line(&mut source, limit, "test") {
                        Ok(Some(line)) if accepted => assert_eq!(line.len(), limit),
                        Err(error) if !accepted => assert!(
                            error
                                .to_string()
                                .contains(&format!("expected a line of at most {limit} bytes")),
                            "received: {error}"
                        ),
                        other => panic!(
                            "({content} bytes, {chunk} a read): expected accepted = {accepted} | \
                             received: {:?}",
                            other.map(|line| line.map(|line| line.len()))
                        ),
                    }
                }
            }
        }
    }

    #[test]
    fn error_code_from_a_newer_daemon_reads_as_other() {
        let error: ControlError =
            serde_json::from_str(r#"{"code":"not-invented-yet","message":"m"}"#).unwrap();
        assert_eq!(error.code, ErrorCode::Other);
        assert_eq!(error.to_string(), "m");
        let known: ControlError =
            serde_json::from_str(r#"{"code":"vault-locked","message":"m"}"#).unwrap();
        assert_eq!(known.code, ErrorCode::VaultLocked);
    }

    /// A stream that answers every request with prepared bytes.
    struct ScriptedDaemon {
        answers: Cursor<Vec<u8>>,
        received: Vec<u8>,
    }

    impl ScriptedDaemon {
        fn answering(responses: &[Response]) -> Self {
            let mut answers = Vec::new();
            for response in responses {
                write_response(&mut answers, response).unwrap();
            }
            Self::sending(answers)
        }

        /// Sends `lines` as they are, whatever is asked.
        fn sending(lines: Vec<u8>) -> Self {
            Self { answers: Cursor::new(lines), received: Vec::new() }
        }
    }

    impl Read for ScriptedDaemon {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.answers.read(buffer)
        }
    }

    impl ScriptedDaemon {
        /// Input is pending while prepared bytes are left to send.
        fn input_pending(&self) -> bool {
            self.answers.position() < self.answers.get_ref().len() as u64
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

    /// A daemon that answers each request `delay` after it was sent, and whose reads fail
    /// once `interrupted` is set, as a stream's do after its interrupter ran.
    struct SlowDaemon {
        answers: Cursor<Vec<u8>>,
        delay: Duration,
        sent_at: Option<std::time::Instant>,
        interrupted: Arc<std::sync::atomic::AtomicBool>,
    }

    impl SlowDaemon {
        fn answering(response: &Response, delay: Duration) -> Self {
            let mut answers = Vec::new();
            write_response(&mut answers, response).unwrap();
            Self {
                answers: Cursor::new(answers),
                delay,
                sent_at: None,
                interrupted: Arc::default(),
            }
        }

        /// A deadline that interrupts this daemon's stream, every bounded wait capped at
        /// `cap`.
        fn deadline_capped_at(&self, cap: Duration) -> AnswerDeadline {
            let interrupted = Arc::clone(&self.interrupted);
            AnswerDeadline {
                cap: Some(cap),
                ..AnswerDeadline::new(r"\\.\pipe\slow-control", move || {
                    interrupted.store(true, std::sync::atomic::Ordering::SeqCst);
                })
            }
        }
    }

    impl Read for SlowDaemon {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            loop {
                if self.interrupted.load(std::sync::atomic::Ordering::SeqCst) {
                    return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "interrupted"));
                }
                if self.sent_at.is_some_and(|sent_at| sent_at.elapsed() >= self.delay) {
                    return self.answers.read(buffer);
                }
                thread::sleep(Duration::from_millis(2));
            }
        }
    }

    impl Write for SlowDaemon {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.sent_at.get_or_insert_with(std::time::Instant::now);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_requests_that_may_open_a_dialog_wait_on_a_person() {
        for request in every_request() {
            let expected = match request.name() {
                "ssh-unlock"
                | "ssh-set-policy"
                | "ssh-tpm-create"
                | "ssh-tpm-delete"
                | "ssh-enclave-create"
                | "ssh-add"
                | "reload"
                | "settings-set"
                | "vault-unlock"
                | "vault-quick-unlock-enable"
                | "vault-login"
                | "vault-run"
                | "vault-credential"
                | "vault-login-api-key"
                | "vault-login-sso"
                | "vault-create-login"
                | "vault-edit-login"
                | "vault-trash"
                | "vault-create-ssh-key"
                | "vault-edit-ssh-key"
                | "vault-create-note"
                | "vault-edit-note"
                | "vault-create-card"
                | "vault-edit-card"
                | "vault-create-identity"
                | "vault-edit-identity"
                | "vault-restore"
                | "vault-move"
                | "vault-folder-create"
                | "vault-folder-rename"
                | "vault-folder-move"
                | "vault-folder-remove"
                | "vault-folder-restore"
                | "vault-approve-source"
                | "vault-trash-empty"
                | "vault-history-restore"
                | "vault-history-remove"
                | "vault-keepass-create"
                | "vault-setup"
                | "vault-keepass-change-key"
                | "vault-keepass-settings-set"
                | "vault-delete"
                | "vault-create-in-collections"
                | "browser-pair"
                | "browser-fill"
                | "browser-revoke" => AnswerWait::OnPerson,
                "vault-export" => AnswerWait::OnPerson,
                "vault-import" => match request {
                    Request::VaultImport { dry_run: true, prompt: false, .. } => {
                        AnswerWait::Within(QUICK_ANSWER_WAIT)
                    }
                    _ => AnswerWait::OnPerson,
                },
                // Read-only, no dialog: the default arm below.
                "vault-items"
                | "vault-search"
                | "vault-trashed"
                | "vault-get"
                | "vault-folders"
                | "vault-collections"
                | "vault-history"
                | "vault-history-password"
                | "vault-attachment-get"
                | "vault-keepass-settings" => {
                    let asks = matches!(
                        request,
                        Request::VaultItems { prompt: true, .. }
                            | Request::VaultFolders { prompt: true }
                            | Request::VaultCollections { prompt: true }
                            | Request::VaultHistory { prompt: true, .. }
                            | Request::VaultHistoryPassword { prompt: true, .. }
                            | Request::VaultAttachmentGet { prompt: true, .. }
                            | Request::VaultKeepassSettings { prompt: true }
                            | Request::VaultTrashed { prompt: true, .. }
                            | Request::VaultSearch { prompt: true, .. }
                            | Request::VaultGet { prompt: true, .. }
                    );
                    if asks { AnswerWait::OnPerson } else { AnswerWait::Within(QUICK_ANSWER_WAIT) }
                }
                "vault-sync" => AnswerWait::Within(SERVER_ANSWER_WAIT),
                _ => AnswerWait::Within(QUICK_ANSWER_WAIT),
            };
            assert_eq!(request.answer_wait(), expected, "(answer wait of {request:?})");
        }
    }

    #[test]
    fn a_late_answer_is_given_up_on_within_the_wait_and_names_the_daemon() {
        let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_secs(30));
        let deadline = daemon.deadline_capped_at(Duration::from_millis(100));
        let mut client = Client::with_answer_deadline(daemon, deadline);

        let started = std::time::Instant::now();
        let late = client.call(&Request::Status);
        let waited = started.elapsed();

        assert!(
            waited >= Duration::from_millis(100) && waited < Duration::from_secs(5),
            "(late answer): expected to give up after 0.1s | received: after {waited:?}"
        );
        let Err(error) = late else {
            panic!("(late answer): expected NoAnswer | received: {late:?}")
        };
        assert_eq!(
            error.to_string(),
            r"(agent at \\.\pipe\slow-control): expected an answer within 0.1s | received: none; if it hangs, `chaveiro stop --force` ends it"
        );
    }

    #[test]
    fn an_answer_in_time_comes_back_and_leaves_the_stream_usable() {
        let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_millis(20));
        let deadline = daemon.deadline_capped_at(Duration::from_secs(5));
        let mut client = Client::with_answer_deadline(daemon, deadline);

        assert_eq!(client.call(&Request::Stop).unwrap(), Response::Stopping);
        // The clock of that call is stopped: it never interrupts the stream later.
        thread::sleep(Duration::from_millis(50));
        let daemon = client.into_inner();
        assert!(
            !daemon.interrupted.load(std::sync::atomic::Ordering::SeqCst),
            "(stream after an answer in time): expected it never interrupted"
        );
    }

    #[test]
    fn a_request_that_waits_on_a_person_is_never_cut_short() {
        let unlocked =
            Response::SshUnlocked { key: "work".into(), already: false, remaining_seconds: None };
        let daemon = SlowDaemon::answering(&unlocked, Duration::from_millis(300));
        let deadline = daemon.deadline_capped_at(Duration::from_millis(50));
        let mut client = Client::with_answer_deadline(daemon, deadline);

        let unlock = Request::SshUnlock { key: "work".into(), keep_for: None };
        assert_eq!(client.call(&unlock).unwrap(), unlocked, "(answer after 0.3s, cap 0.05s)");
    }

    #[test]
    fn a_client_without_a_deadline_waits_as_long_as_it_takes() {
        let daemon = SlowDaemon::answering(&Response::Stopping, Duration::from_millis(150));
        let mut client = Client::new(daemon);
        assert_eq!(client.call(&Request::Status).unwrap(), Response::Stopping);
    }

    /// No sleeps: a loaded machine runs the clock's thread when it can, so the test waits
    /// for what that thread does.
    #[test]
    fn a_clock_stopped_in_time_never_interrupts_and_one_run_out_says_so() {
        // Far longer than the thread needs; reached only when it never comes.
        let patience = Duration::from_secs(60);
        let interrupt_and_interrupted = || {
            let (sent, interrupted) = mpsc::channel();
            let interrupt: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                let _ = sent.send(());
            });
            (interrupt, interrupted)
        };

        // A wait that cannot pass, so the clock is stopped in time whatever the load. The
        // thread then ends, and dropping the interrupt unused closes the channel.
        let (interrupt, interrupted) = interrupt_and_interrupted();
        let stopped = AnswerClock::start(Duration::from_secs(3600), interrupt).unwrap();
        assert!(!stopped.stop(), "(clock stopped at once): expected it not run out");
        assert_eq!(interrupted.recv_timeout(patience), Err(RecvTimeoutError::Disconnected));

        let (interrupt, interrupted) = interrupt_and_interrupted();
        let late = AnswerClock::start(Duration::from_millis(1), interrupt).unwrap();
        assert_eq!(interrupted.recv_timeout(patience), Ok(()), "(1 ms clock): an interrupt");
        assert!(late.stop(), "(clock stopped after its wait): expected it run out");
        assert_eq!(interrupted.recv_timeout(patience), Err(RecvTimeoutError::Disconnected));
    }

    fn assert_all_zero(bytes: &[u8], what: &str) {
        let left = bytes.iter().filter(|byte| **byte != 0).count();
        assert_eq!(
            left,
            0,
            "({what}): expected every byte wiped | received: {left} of {} bytes not zero",
            bytes.len()
        );
    }

    #[test]
    fn wiped_line_writer_writes_what_serde_json_writes() {
        // Long enough to grow the writer past its first buffer.
        let field = VaultFieldValue {
            item: "Mail".into(),
            item_id: "0f3c".into(),
            field: "notes".into(),
            value: SecretText::new("long secret ".repeat(400)),
            seconds_remaining: None,
        };
        let response = Response::VaultField(field);
        let mut written = Vec::new();
        write_response(&mut written, &response).unwrap();
        let mut expected = serde_json::to_vec(&response).unwrap();
        expected.push(b'\n');
        assert!(written == expected, "(written line): expected the serde_json bytes and a newline");
    }

    #[test]
    fn wiping_reader_wipes_a_consumed_line_and_keeps_the_next() {
        let lines = b"{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n{\"answer\":\"refused\"}\n";
        let mut reader = WipingBufReader::new(Cursor::new(lines.to_vec()));
        let Some(TerminalAnswer::Secret { secret }) = read_terminal_answer(&mut reader).unwrap()
        else {
            panic!("(first answer): expected a secret");
        };
        assert_eq!(secret.expose(), "hunter2");
        let first = lines.iter().position(|byte| *byte == b'\n').unwrap() + 1;
        assert_all_zero(&reader.whole_buffer()[..first], "consumed answer in the read buffer");
        assert_eq!(reader.buffer(), &lines[first..], "(unread bytes): expected the second line");
        assert_eq!(read_terminal_answer(&mut reader).unwrap(), Some(TerminalAnswer::Refused));
        assert_all_zero(reader.whole_buffer(), "read buffer after both answers");
    }

    #[test]
    fn wiping_reader_reads_a_line_longer_than_its_buffer() {
        let long = "y".repeat(READ_BUFFER_CAPACITY * 3);
        let mut source = format!("{long}\n").into_bytes();
        source.extend_from_slice(b"next\n");
        let mut reader = WipingBufReader::new(Cursor::new(source));
        let line = read_line(&mut reader, MAX_RESPONSE_LENGTH, "long line").unwrap().unwrap();
        assert!(line.as_slice() == long.as_bytes(), "(long line): expected {} y bytes", long.len());
        let next = read_line(&mut reader, MAX_RESPONSE_LENGTH, "next line").unwrap().unwrap();
        assert_eq!(next.as_slice(), b"next");
        assert_eq!(read_line(&mut reader, MAX_RESPONSE_LENGTH, "end").unwrap(), None);
    }

    #[test]
    fn client_read_buffer_holds_no_revealed_secret_after_the_call() {
        let field = VaultFieldValue {
            item: "Mail".into(),
            item_id: "0f3c".into(),
            field: "password".into(),
            value: SecretText::new("hunter2".into()),
            seconds_remaining: None,
        };
        let mut client = Client::new(ScriptedDaemon::answering(&[Response::VaultField(field)]));
        let request =
            Request::VaultGet { item: "Mail".into(), field: "password".into(), prompt: false };
        let Response::VaultField(released) = client.call(&request).unwrap() else {
            panic!("(vault-get): expected a vault-field answer");
        };
        assert_eq!(released.value.expose(), "hunter2");
        assert_all_zero(client.stream.whole_buffer(), "client read buffer after vault-get");
    }

    #[test]
    fn client_sends_the_request_and_returns_the_answer() {
        let daemon =
            ScriptedDaemon::answering(&[Response::SshLocked { locked: 1 }, Response::Stopping]);
        let mut client = Client::new(daemon);
        let first = client.call(&Request::SshLock { key: Some("work".into()) }).unwrap();
        assert_eq!(first, Response::SshLocked { locked: 1 });
        assert_eq!(client.call(&Request::Stop).unwrap(), Response::Stopping);
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            "{\"version\":1,\"request\":\"ssh-lock\",\"key\":\"work\"}\n{\"version\":1,\"request\":\"stop\"}\n"
        );
    }

    #[test]
    fn client_turns_an_error_answer_and_a_closed_connection_into_errors() {
        let refused = ControlError::new(
            ErrorCode::UnknownKey,
            "(key): expected a served key | received: \"x\"",
        );
        let mut client =
            Client::new(ScriptedDaemon::answering(&[Response::Error(refused.clone())]));
        match client.call(&Request::SshLock { key: Some("x".into()) }) {
            Err(CallError::Refused(error)) => assert_eq!(error, refused),
            other => panic!("expected Refused | received: {other:?}"),
        }
        match client.call(&Request::Status) {
            Err(error @ CallError::Closed) => {
                assert!(error.to_string().contains("the daemon closed the connection"));
            }
            other => panic!("expected Closed | received: {other:?}"),
        }
    }

    #[test]
    fn client_reports_an_answer_it_cannot_read() {
        let daemon = ScriptedDaemon {
            answers: Cursor::new(b"{\"response\":\"hologram\"}\n".to_vec()),
            received: Vec::new(),
        };
        match Client::new(daemon).call(&Request::Status) {
            Err(CallError::Io(error)) => {
                assert!(error.to_string().starts_with("(control response): expected"), "{error}");
            }
            other => panic!("expected Io | received: {other:?}"),
        }
    }

    fn key_ask(rejected: Option<&str>) -> TerminalAsk {
        TerminalAsk {
            ask: TerminalSecret::Passphrase,
            action: TerminalAction::Unlock,
            subject: TerminalSubject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
            },
            code_source: None,
            rejected: rejected.map(str::to_owned),
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        }
    }

    fn line_of<T: Serialize>(message: &T) -> String {
        let mut line = Vec::new();
        write_line(&mut line, message).unwrap();
        String::from_utf8(line).unwrap()
    }

    #[test]
    fn a_request_offering_the_terminal_says_so_beside_the_version() {
        let mut client = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
        client
            .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |_, _| {
                TerminalAnswer::Refused
            })
            .unwrap();
        // This client types the word of an ask that has one, so it says so.
        assert_eq!(
            String::from_utf8(client.into_inner().received).unwrap(),
            "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"vault-unlock\"}\n"
        );

        let offered =
            "{\"version\":1,\"terminal\":true,\"request\":\"ssh-lock\",\"key\":\"work\"}\n";
        assert_eq!(
            read_request(&mut Cursor::new(offered)).unwrap(),
            Some(Ok(IncomingRequest {
                request: Request::SshLock { key: Some("work".into()) },
                terminal: true,
                terminal_confirm: false,
                vault: None,
            }))
        );
        // A flag of the wrong shape is a malformed request, not a silent no.
        let error = refusal(r#"{"version":1,"terminal":"yes","request":"status"}"#);
        assert_eq!(error.code, ErrorCode::Malformed, "{error}");
    }

    /// #313: the step before a secret is a capability the client offers. The daemon reads
    /// it only beside a terminal, so a client that does not say so (every client older than
    /// the step) is read as not confirming.
    #[test]
    fn a_client_offers_to_confirm_beside_its_terminal_or_not_at_all() {
        let read = |line: &str| {
            read_request(&mut Cursor::new(format!("{line}\n"))).unwrap().unwrap().unwrap()
        };
        let confirms = read(
            r#"{"version":1,"terminal":true,"terminal_confirm":true,"request":"vault-unlock"}"#,
        );
        assert!(confirms.terminal && confirms.terminal_confirm, "(offered both): {confirms:?}");

        let older = read(r#"{"version":1,"terminal":true,"request":"vault-unlock"}"#);
        assert!(older.terminal, "(older client): expected its terminal offered | {older:?}");
        assert!(!older.terminal_confirm, "(older client): expected no step offered | {older:?}");

        let no_terminal = read(r#"{"version":1,"terminal_confirm":true,"request":"vault-unlock"}"#);
        assert!(
            !no_terminal.terminal && !no_terminal.terminal_confirm,
            "(step without a terminal): expected nothing offered | received: {no_terminal:?}"
        );
        let error =
            refusal(r#"{"version":1,"terminal":true,"terminal_confirm":1,"request":"status"}"#);
        assert_eq!(
            error.code,
            ErrorCode::Malformed,
            "(terminal_confirm 1): expected a refusal | {error}"
        );

        // Neither a plain call nor a bare request offers it: only a client that answers.
        let mut plain = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
        plain.call(&Request::VaultUnlock).unwrap();
        let mut sent = Vec::new();
        write_request(&mut sent, &Request::VaultUnlock).unwrap();
        for line in [
            String::from_utf8(plain.into_inner().received).unwrap(),
            String::from_utf8(sent).unwrap(),
        ] {
            assert!(!line.contains("terminal"), "(request without a terminal): received: {line}");
        }
    }

    /// #313: a confirm word is on the wire only when the ask has one, and a client that
    /// does not know the field reads the ask whole without it, which is why the daemon must
    /// not send one to a client that did not offer the step.
    #[test]
    fn a_confirm_word_is_on_the_wire_only_when_there_is_one() {
        let plain = key_ask(None);
        assert!(
            !line_of(&plain).contains("confirm_word"),
            "(ask without a step): received: {}",
            line_of(&plain)
        );
        let confirming = TerminalAsk { confirm_word: Some("work".into()), ..key_ask(None) };
        let line = line_of(&confirming);
        assert!(line.contains(r#""confirm_word":"work""#), "(ask with a step): received: {line}");
        assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), confirming);

        /// The ask as a client written before the step reads it.
        #[derive(Deserialize)]
        struct AskBeforeTheStep {
            ask: TerminalSecret,
            action: TerminalAction,
        }
        let older: AskBeforeTheStep = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (older.ask, older.action),
            (TerminalSecret::Passphrase, TerminalAction::Unlock),
            "(older client): expected the ask read without any sign of the step"
        );
    }

    /// #394: the messages of the details travel beside their English lines, and only when
    /// there are any.
    #[test]
    fn detail_messages_are_on_the_wire_beside_the_english_lines_and_only_when_there_are_any() {
        let plain = key_ask(None);
        assert!(
            !line_of(&plain).contains("detail_messages"),
            "(ask without details): received: {}",
            line_of(&plain)
        );
        let with_details = TerminalAsk {
            details: vec!["To the top level.".into()],
            detail_messages: vec![TerminalDetail::ToTopLevel],
            ..key_ask(None)
        };
        let line = line_of(&with_details);
        assert!(
            line.contains(r#""details":["To the top level."]"#)
                && line.contains(r#""detail_messages":[{"detail":"to-top-level"}]"#),
            "(ask with details): expected the lines and the messages | received: {line}"
        );
        assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), with_details);
    }

    /// #394: a client written before the messages reads an ask that carries them as it
    /// read any ask, from the English lines, and ignores what it does not know.
    #[test]
    fn a_client_older_than_the_messages_reads_the_english_lines_of_a_new_daemon() {
        let line = line_of(&TerminalAsk {
            details: vec!["The folder holds 3 item(s).".into()],
            detail_messages: vec![TerminalDetail::FolderHolds { items: 3 }],
            ..key_ask(None)
        });

        /// The ask as a client written before the messages reads it.
        #[derive(Deserialize)]
        struct AskBeforeTheMessages {
            ask: TerminalSecret,
            #[serde(default)]
            details: Vec<String>,
        }
        let older: AskBeforeTheMessages = serde_json::from_str(&line).unwrap();
        assert_eq!(
            (older.ask, older.details),
            (TerminalSecret::Passphrase, vec!["The folder holds 3 item(s).".to_owned()]),
            "(older client): expected the English line read as it always was"
        );
    }

    /// #394: an ask from a daemon older than the messages has none, and a newer daemon's
    /// message of a kind this client lacks reads as `Other` instead of failing the ask.
    #[test]
    fn a_client_reads_an_ask_from_an_older_or_a_newer_daemon() {
        let from_older = r#"{"ask":"master-password","action":"empty-trash","subject":{"type":"database","path":"/v.kdbx"},"details":["To the top level."]}"#;
        let ask: TerminalAsk = serde_json::from_str(from_older).unwrap();
        assert_eq!(
            (ask.details, ask.detail_messages),
            (vec!["To the top level.".to_owned()], Vec::new()),
            "(ask from an older daemon): expected the lines without messages"
        );

        let from_newer = r#"{"ask":"master-password","action":"empty-trash","subject":{"type":"database","path":"/v.kdbx"},"details":["To the top level.","A line of the future."],"detail_messages":[{"detail":"to-top-level"},{"detail":"line-of-the-future","with":1}]}"#;
        let ask: TerminalAsk = serde_json::from_str(from_newer).unwrap();
        assert_eq!(
            ask.detail_messages,
            [TerminalDetail::ToTopLevel, TerminalDetail::Other],
            "(ask from a newer daemon): expected the unknown kind read as other"
        );
    }

    /// #397: the reason of a rejection travels beside its English sentence, and only when
    /// there is one.
    #[test]
    fn a_rejection_reason_is_on_the_wire_beside_the_english_sentence_and_only_when_there_is_one() {
        let plain = key_ask(Some("Windows Hello did not unlock the vault."));
        assert!(
            !line_of(&plain).contains("rejection"),
            "(rejected without a reason): received: {}",
            line_of(&plain)
        );
        let reasoned = TerminalAsk {
            rejection: Some(Rejection::WrongPassphrase),
            ..key_ask(Some(Rejection::WrongPassphrase.english()))
        };
        let line = line_of(&reasoned);
        assert!(
            line.contains(r#""rejected":"Wrong passphrase. Try again.""#)
                && line.contains(r#""rejection":{"reason":"wrong-passphrase"}"#),
            "(rejected with a reason): expected the sentence and the reason | received: {line}"
        );
        assert_eq!(serde_json::from_str::<TerminalAsk>(&line).unwrap(), reasoned);
    }

    /// #397: a client written before the reasons reads the English sentence of a new
    /// daemon, and a client reads an older daemon's ask (no reason) or a newer daemon's
    /// (a reason it lacks) without failing it.
    #[test]
    fn a_rejection_reads_across_a_daemon_and_a_client_of_other_ages() {
        let line = line_of(&TerminalAsk {
            rejection: Some(Rejection::WrongMasterPassword),
            ..key_ask(Some(Rejection::WrongMasterPassword.english()))
        });
        /// The ask as a client written before the reasons reads it.
        #[derive(Deserialize)]
        struct AskBeforeTheReasons {
            rejected: Option<String>,
        }
        let older: AskBeforeTheReasons = serde_json::from_str(&line).unwrap();
        assert_eq!(
            older.rejected.as_deref(),
            Some("Wrong master password. Try again."),
            "(older client): expected the English sentence read as it always was"
        );

        let from_older_daemon = r#"{"ask":"passphrase","action":"unlock","subject":{"type":"ssh-key","name":"w","fingerprint":"f","algorithm":"a"},"rejected":"Wrong passphrase. Try again."}"#;
        let ask: TerminalAsk = serde_json::from_str(from_older_daemon).unwrap();
        assert_eq!(
            (ask.rejected.as_deref(), ask.rejection),
            (Some("Wrong passphrase. Try again."), None),
            "(ask from an older daemon): expected the sentence without a reason"
        );

        let from_newer = from_older_daemon.replace(
            r#""rejected""#,
            r#""rejection":{"reason":"too-many-tries","left":0},"rejected""#,
        );
        let ask: TerminalAsk = serde_json::from_str(&from_newer).unwrap();
        assert_eq!(
            ask.rejection,
            Some(Rejection::Other),
            "(ask from a newer daemon): expected the unknown reason read as other"
        );
    }

    /// #208: a request names its vault beside the version; one that names none is for the
    /// default vault.
    #[test]
    fn a_request_names_its_vault_beside_the_version() {
        let named = "{\"version\":1,\"vault\":\"work\",\"request\":\"vault-unlock\"}\n";
        assert_eq!(
            read_request(&mut Cursor::new(named)).unwrap(),
            Some(Ok(IncomingRequest {
                request: Request::VaultUnlock,
                terminal: false,
                terminal_confirm: false,
                vault: Some("work".to_owned()),
            }))
        );
        let error = refusal(r#"{"version":1,"vault":7,"request":"vault-unlock"}"#);
        assert_eq!(error.code, ErrorCode::Malformed, "(vault 7): expected a refusal | {error}");
        assert!(
            capabilities().iter().any(|name| name == capability::VAULT_NAMES),
            "(capabilities): expected {} listed",
            capability::VAULT_NAMES
        );
    }

    /// #208: a client told a vault's name sends it with every request, plain and
    /// answering, and the daemon reads it back; told none, it sends none.
    #[test]
    fn a_client_names_its_vault_in_every_request_once_told() {
        let mut client =
            Client::new(ScriptedDaemon::answering(&[Response::Stopping, Response::Stopping]));
        client.name_vault(Some("work".to_owned()));
        client.call(&Request::VaultLock).unwrap();
        client
            .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |_, _| {
                TerminalAnswer::Refused
            })
            .unwrap();
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            "{\"version\":1,\"vault\":\"work\",\"request\":\"vault-lock\"}\n\
             {\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"vault\":\"work\",\"request\":\"vault-unlock\"}\n"
        );
        let read = read_request(&mut Cursor::new(sent.lines().next().unwrap().to_owned() + "\n"))
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(read.vault.as_deref(), Some("work"), "(read back): {read:?}");

        let mut unnamed = Client::new(ScriptedDaemon::answering(&[Response::Stopping]));
        unnamed.name_vault(None);
        unnamed.call(&Request::VaultLock).unwrap();
        assert_eq!(
            String::from_utf8(unnamed.into_inner().received).unwrap(),
            "{\"version\":1,\"request\":\"vault-lock\"}\n"
        );
    }

    /// #208: the status lists every vault with its name beside the vault it always had,
    /// and a status without the list, from an older daemon, still reads.
    #[test]
    fn the_status_lists_every_vault_and_one_without_the_list_still_reads() {
        let row = |name: &str| VaultRow {
            name: name.to_owned(),
            status: sample_vault(),
            lock_after: "15m".to_owned(),
            relock_on: vec!["screen-lock".to_owned(), "suspend".to_owned()],
            quick_unlock: Some(false),
        };
        let status = DaemonStatus { vaults: vec![row("default"), row("work")], ..sample_status() };
        let line = serde_json::to_string(&status).unwrap();
        for wanted in [
            r#""vault":{"server""#,
            r#""vaults":[{"name":"default","server""#,
            r#""lock_after":"15m","relock_on":["screen-lock","suspend"],"quick_unlock":false"#,
            r#"{"name":"work""#,
        ] {
            assert!(line.contains(wanted), "(status json): expected {wanted} | received: {line}");
        }
        assert_eq!(serde_json::from_str::<DaemonStatus>(&line).unwrap(), status);

        let older = serde_json::to_string(&sample_status()).unwrap();
        assert!(!older.contains("\"vaults\""), "(no rows): expected no vaults | received: {older}");
        assert_eq!(serde_json::from_str::<DaemonStatus>(&older).unwrap().vaults, Vec::new());
    }

    #[test]
    fn terminal_messages_have_a_stable_wire_form() {
        assert_eq!(
            line_of(&key_ask(Some("Wrong passphrase. Try again."))),
            "{\"ask\":\"passphrase\",\"action\":\"unlock\",\"subject\":{\"type\":\"ssh-key\",\
             \"name\":\"work\",\"fingerprint\":\"SHA256:abc\",\"algorithm\":\"ED25519\"},\
             \"rejected\":\"Wrong passphrase. Try again.\"}\n"
        );
        let code = TerminalAsk {
            ask: TerminalSecret::Code,
            action: TerminalAction::Login,
            subject: TerminalSubject::Vault {
                account: "ana@example.com".into(),
                server: "https://vault.example.com".into(),
            },
            code_source: Some(TerminalCodeSource::Email {
                address: Some("a***@example.com".into()),
            }),
            rejected: None,
            rejection: None,
            details: Vec::new(),
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        };
        assert_eq!(
            line_of(&code),
            "{\"ask\":\"code\",\"action\":\"login\",\"subject\":{\"type\":\"vault\",\
             \"account\":\"ana@example.com\",\"server\":\"https://vault.example.com\"},\
             \"code_source\":{\"type\":\"email\",\"address\":\"a***@example.com\"}}\n"
        );
        let new_key = TerminalAsk {
            ask: TerminalSecret::MasterPassword,
            action: TerminalAction::SaveSshKey,
            subject: TerminalSubject::VaultItem { item: "laptop".into() },
            code_source: None,
            rejected: None,
            rejection: None,
            details: vec!["Policy: gate none (looser than the default)".into()],
            detail_messages: Vec::new(),
            vault: None,
            confirm_word: None,
        };
        assert_eq!(
            line_of(&new_key),
            "{\"ask\":\"master-password\",\"action\":\"save-ssh-key\",\"subject\":{\"type\":\
             \"vault-item\",\"item\":\"laptop\"},\"details\":[\"Policy: gate none (looser than \
             the default)\"]}\n"
        );
        // An older client reads the new action as one it does not know.
        let older: TerminalAction = serde_json::from_str("\"save-something-else\"").unwrap();
        assert_eq!(older, TerminalAction::Other);
        let secret = TerminalAnswer::Secret { secret: SecretText::new("hunter2".into()) };
        assert_eq!(line_of(&secret), "{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n");
        assert_eq!(line_of(&TerminalAnswer::Refused), "{\"answer\":\"refused\"}\n");
    }

    #[test]
    fn a_typed_secret_never_shows_in_debug_output() {
        let answer = TerminalAnswer::Secret { secret: SecretText::new("hunter2".into()) };
        let printed = format!("{answer:?}");
        assert!(
            !printed.contains("hunter2"),
            "(Debug): expected the secret redacted | received: {printed}"
        );
    }

    #[test]
    fn an_ask_from_a_newer_daemon_reads_as_other() {
        let line = br#"{"ask":"fingerprint-scan","action":"teleport","subject":{"type":"hologram","x":1},"code_source":{"type":"pigeon"}}"#;
        let DaemonLine::Ask(ask) = decode_daemon_line(line).unwrap() else {
            panic!("expected an ask");
        };
        assert_eq!(
            (ask.ask, ask.action, ask.subject, ask.code_source),
            (
                TerminalSecret::Other,
                TerminalAction::Other,
                TerminalSubject::Other,
                Some(TerminalCodeSource::Other)
            )
        );
    }

    #[test]
    fn answers_are_read_and_a_malformed_one_does_not_echo_the_secret() {
        let lines = "{\"answer\":\"secret\",\"secret\":\"hunter2\"}\n{\"answer\":\"refused\"}\n";
        let mut source = Cursor::new(lines);
        let Some(TerminalAnswer::Secret { secret }) = read_terminal_answer(&mut source).unwrap()
        else {
            panic!("expected a secret");
        };
        assert_eq!(secret.expose(), "hunter2");
        assert_eq!(read_terminal_answer(&mut source).unwrap(), Some(TerminalAnswer::Refused));
        assert_eq!(read_terminal_answer(&mut source).unwrap(), None);

        let wrong = "{\"answer\":\"secret\",\"secret\":\"hunter2\",\"extra\":[}\n";
        let error = read_terminal_answer(&mut Cursor::new(wrong)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("hunter2"), "received: {error}");
    }

    #[test]
    fn a_client_answers_each_ask_until_the_response_comes() {
        let mut answers = String::new();
        answers.push_str(&line_of(&key_ask(None)));
        answers.push_str(&line_of(&key_ask(Some("Wrong passphrase. Try again."))));
        answers.push_str(&line_of(&Response::SshLocked { locked: 0 }));
        let daemon =
            ScriptedDaemon { answers: Cursor::new(answers.into_bytes()), received: Vec::new() };
        let mut client = Client::new(daemon);
        let mut seen = Vec::new();

        let response = client
            .call_answering(&Request::VaultUnlock, &ScriptedDaemon::input_pending, &mut |ask, _| {
                seen.push(ask.rejected.clone());
                let typed = if ask.rejected.is_none() { "wrong" } else { "right" };
                TerminalAnswer::Secret { secret: SecretText::new(typed.into()) }
            })
            .unwrap();

        assert_eq!(response, Response::SshLocked { locked: 0 });
        assert_eq!(seen, [None, Some("Wrong passphrase. Try again.".to_owned())]);
        let sent = String::from_utf8(client.into_inner().received).unwrap();
        assert_eq!(
            sent,
            "{\"version\":1,\"terminal\":true,\"terminal_confirm\":true,\"request\":\"vault-unlock\"}\n\
             {\"answer\":\"secret\",\"secret\":\"wrong\"}\n\
             {\"answer\":\"secret\",\"secret\":\"right\"}\n"
        );
    }

    #[test]
    fn an_answer_sees_whether_the_daemon_gave_up_on_the_question() {
        // Waiting for the answer: only the ask has come.
        let waiting = ScriptedDaemon::sending(line_of(&key_ask(None)).into_bytes());
        let mut gave_up_while_waiting = None;
        let _ = Client::new(waiting).call_answering(
            &Request::VaultUnlock,
            &ScriptedDaemon::input_pending,
            &mut |_, gave_up| {
                gave_up_while_waiting = Some(gave_up());
                TerminalAnswer::Refused
            },
        );
        assert_eq!(
            gave_up_while_waiting,
            Some(false),
            "(daemon still waiting): expected gave_up false | received: {gave_up_while_waiting:?}"
        );

        // Timed out: the response follows the ask before anything was typed.
        let mut lines = line_of(&key_ask(None));
        lines.push_str(&line_of(&Response::Error(
            ControlError::new(ErrorCode::NotApproved, "nobody answered").with_reason("timeout"),
        )));
        let mut gave_up_after_timeout = None;
        let outcome = Client::new(ScriptedDaemon::sending(lines.into_bytes())).call_answering(
            &Request::VaultUnlock,
            &ScriptedDaemon::input_pending,
            &mut |_, gave_up| {
                gave_up_after_timeout = Some(gave_up());
                TerminalAnswer::Refused
            },
        );
        assert_eq!(
            gave_up_after_timeout,
            Some(true),
            "(daemon timed out): expected gave_up true | received: {gave_up_after_timeout:?}"
        );
        assert!(matches!(outcome, Err(CallError::Refused(_))), "received: {outcome:?}");
    }

    #[test]
    fn a_client_offering_the_terminal_reads_a_refusal_or_a_closed_connection() {
        let refused = ControlError::new(ErrorCode::NotApproved, "no answer in time");
        let mut answers = line_of(&key_ask(None));
        answers.push_str(&line_of(&Response::Error(refused.clone())));
        let daemon =
            ScriptedDaemon { answers: Cursor::new(answers.into_bytes()), received: Vec::new() };
        match Client::new(daemon).call_answering(
            &Request::VaultUnlock,
            &ScriptedDaemon::input_pending,
            &mut |_, _| TerminalAnswer::Refused,
        ) {
            Err(CallError::Refused(error)) => assert_eq!(error, refused),
            other => panic!("expected Refused | received: {other:?}"),
        }

        let daemon = ScriptedDaemon {
            answers: Cursor::new(line_of(&key_ask(None)).into_bytes()),
            received: Vec::new(),
        };
        let closed = Client::new(daemon).call_answering(
            &Request::VaultUnlock,
            &ScriptedDaemon::input_pending,
            &mut |_, _| TerminalAnswer::Refused,
        );
        assert!(matches!(closed, Err(CallError::Closed)), "received: {closed:?}");
    }
}
