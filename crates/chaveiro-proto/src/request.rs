// SPDX-License-Identifier: GPL-3.0-or-later

//! What a client asks of the daemon, and how long it waits for the answer.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::item_writes::{
    PasswordRules, VaultCard, VaultCardChanges, VaultIdentity, VaultIdentityChanges, VaultLogin,
    VaultLoginChanges, VaultNewItem, VaultNote, VaultNoteChanges,
};
use crate::items::{BrowserProof, VaultCredentialQuery, VaultRunField};
use crate::keepass::{KeepassSettingsChanges, NewVaultSource};
use crate::ssh::{SshKeyPolicy, VaultNewSshKey, VaultSshKeyChanges};
use crate::status::SettingEdit;
use crate::transfer::{VaultExportFormat, VaultImportColumn, VaultImportFormat, VaultMergePick};
use crate::wire::{is_asked_by_default, is_false, is_true};
use crate::{SecretText, SshEnclaveAccess};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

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
    /// more requests. See [Events](crate#events).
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
        pub(super) const KNOWN_REQUESTS: &[&str] = &[$($name),+];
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

/// How long [`Request::VaultSync`] may take. It waits for a sync in progress, then runs
/// its own; each renews the session in up to two exchanges with the server and downloads
/// the vault in a third, and the daemon gives up on an exchange after 195 seconds (15 to
/// connect, 180 for the rest). Two syncs of three exchanges come to 19.5 minutes.
pub const SERVER_ANSWER_WAIT: Duration = Duration::from_secs(20 * 60);

#[cfg(test)]
mod tests;
