// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a request is for: the [`Subject`] and the [`Action`] on it, with the keys, fields,
//! policies and vault sources they name.

use serde::{Deserialize, Serialize};

use crate::transfer::{FieldKindChange, ItemPart, LeftBehind, TransferCounts, TransferLeft};
use crate::wire::is_false;

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

/// The secret a request is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Subject {
    /// An SSH private key.
    SshKey {
        /// Name the user gave the key.
        name: String,
        /// `SHA256:...` fingerprint of the public key.
        fingerprint: String,
        /// Human-readable algorithm, such as `ED25519` or `RSA 3072`.
        algorithm: String,
        /// Where the key lives.
        source: KeySource,
    },
    /// One secret field of a vault item.
    VaultField {
        /// Item name.
        item: String,
        /// Field name, such as `password` or `totp`.
        field: String,
    },
    /// The vault as a whole, for an unlock.
    Vault {
        /// Account the vault belongs to, usually an email address.
        account: String,
        /// Server the account lives on.
        server: String,
    },
    /// The daemon's configuration file, for an [`Action::ReloadConfiguration`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    Configuration {
        /// Where the file is, as the daemon names it.
        path: String,
    },
    /// A vault item as a whole, for an [`Action::SaveLogin`] or an [`Action::TrashItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    VaultItem {
        /// Item name.
        item: String,
    },
    /// An item of an organization as a whole, for a write: the change reaches the
    /// organization's other members, and the prompter says so.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    OrganizationItem {
        /// Item name.
        item: String,
        /// The organization's name, as its server sends it.
        organization: String,
    },
    /// A new item of an organization, for the [`Action::SaveLogin`] or
    /// [`Action::SaveItem`] that creates it: everybody with access to its collections gets
    /// it, and the prompter says so.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    NewOrganizationItem {
        /// Item name.
        item: String,
        /// The organization's name, as its server sends it.
        organization: String,
        /// The names of the collections it goes in.
        collections: Vec<String>,
    },
    /// A KeePass database file, for an [`Action::CreateDatabase`], an
    /// [`Action::ChangeMasterKey`], an [`Action::EmptyTrash`] or an
    /// [`Action::ChangeDatabaseSettings`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    Database {
        /// Where the file is, as the daemon names it.
        path: String,
    },
    /// A folder of a vault, for an [`Action::CreateFolder`], [`Action::RenameFolder`],
    /// [`Action::MoveFolder`], [`Action::TrashFolder`], [`Action::DeleteFolder`] or
    /// [`Action::RestoreFolder`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    VaultFolder {
        /// The folder's path, the names of its groups below the root with `/` between them.
        /// For a folder in the recycle bin, the path below the bin.
        folder: String,
    },
    /// A program that is to get fields of vault items, for an [`Action::RunProgram`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this subject fails to read the request, which counts as a denial.
    Program {
        /// The program's file, as the client that will start it names it.
        program: String,
    },
}

/// One field an [`Action::RunProgram`] gives the program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ProgramField {
    /// The environment variable the program gets the value in.
    pub variable: String,
    /// The item's name.
    pub item: String,
    /// Field name, as [`Subject::VaultField`] names it.
    pub field: String,
}

/// Where an SSH key is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeySource {
    /// An encrypted file on this device.
    File,
    /// An item in the synced vault.
    Vault,
    /// A FIDO security key: a file on this device that holds only the handle of a key its
    /// device keeps.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this source fails to read the request, which counts as a denial.
    SecurityKey,
    /// A key made in the machine's TPM (Windows, Linux), whose private half never leaves it.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this source fails to read the request, which counts as a denial.
    Tpm,
    /// A key made in this Mac's Secure Enclave, whose private half never leaves the chip.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this source fails to read the request, which counts as a denial.
    SecureEnclave,
}

impl KeySource {
    /// Whether the key's policy is written in the configuration file whole: a key file, a
    /// security key, a TPM key or a Secure Enclave key. A vault key's policy comes from its
    /// item, which the file can only tighten.
    #[must_use]
    pub const fn policy_is_in_file(self) -> bool {
        matches!(self, Self::File | Self::SecurityKey | Self::Tpm | Self::SecureEnclave)
    }

    /// Whether a device signs for the key, so that nothing is unlocked or kept in the
    /// agent: a security key, a TPM key or a Secure Enclave key.
    #[must_use]
    pub const fn is_device(self) -> bool {
        matches!(self, Self::SecurityKey | Self::Tpm | Self::SecureEnclave)
    }
}

/// What each signature of a Secure Enclave key asks of the person at the Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnclaveAccess {
    /// Touch ID, or the login password where Touch ID is not there or fails.
    Presence,
    /// Touch ID only, with the fingers enrolled when the key was made: enrolling another
    /// finger makes the key unusable.
    Biometry,
}

impl EnclaveAccess {
    /// The word for it on the wire and on the command line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Presence => "presence",
            Self::Biometry => "biometry",
        }
    }
}

/// What the requester wants to do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Action {
    /// Log in to an SSH server.
    SshLogin {
        /// Login name on the server.
        user: String,
        /// Name of the server, when its host key resolves to one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// `SHA256:...` fingerprint of the server's host key, when the client sent it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_key_fingerprint: Option<String>,
        /// The SSH user certificate the login presents, when it logs in with one.
        ///
        /// Added in version 1 of the contract without a change of number, like
        /// [`PromptRequest::quick_unlock`]: a prompter built before it fails to read a
        /// request that carries it, which counts as a denial. A daemon therefore sends it
        /// only to the prompter shipped in the same release.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate: Option<LoginCertificate>,
    },
    /// Sign a file or message, as `ssh-keygen -Y sign` and git do.
    SshSignature {
        /// Purpose of the signature: `git`, `file` and so on.
        namespace: String,
    },
    /// Sign bytes that are neither a login nor an `SSHSIG` signature. The prompter should
    /// present this as unusual.
    SshUnrecognized,
    /// Read the secret itself, for example to print or copy a password.
    Reveal,
    /// Search the notes and the text fields of every item of the vault in the subject for
    /// `words`, and say which items hold them: an answer that tells something about
    /// secrets.
    SearchSecrets {
        /// The words searched for.
        words: String,
    },
    /// Give Git the password of the login in the subject, which `chaveiro git-credential`
    /// asked for on behalf of a server.
    ///
    /// Added in version 1 of the contract without a change of number: the daemon sends it
    /// only to the prompter shipped with it, and any other gets [`Action::Reveal`].
    RevealForGit {
        /// The protocol and host the command was asked about, such as
        /// `https://forge.example`.
        address: String,
    },
    /// Let a browser profile fill the login in the subject on a site.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    FillInBrowser {
        /// The scheme, host and port of the page, such as `https://example.com`.
        site: String,
        /// What the user calls the browser profile.
        profile: String,
        /// Whether an approval lets the profile fill the login there again until the vault
        /// locks.
        until_locked: bool,
    },
    /// Pair a browser profile with the vault in the subject: its extension may then list the
    /// logins of a page, and ask to fill them.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    PairBrowser {
        /// What the user calls the browser profile.
        profile: String,
        /// The `SHA256:` fingerprint of the profile's key.
        fingerprint: String,
    },
    /// Unlock for later use, with no single operation behind it.
    Unlock,
    /// Log in to the account on this device: the vault is downloaded and unlocked.
    Login,
    /// Change the policy of the SSH key in the subject: the daemon rewrites its
    /// configuration once the user approves. Each change names the setting, its value
    /// before and after, and whether it loosens the key. A change that loosens deserves
    /// the user's attention: the prompter should mark it and start on its refusing button.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ChangePolicy {
        /// The settings that change, in the order the configuration documents them.
        changes: Vec<PolicyChange>,
    },
    /// Load the configuration file in the subject, read again since the daemon last loaded
    /// it, which loosens what is listed. The daemon asks only when something loosens, and
    /// keeps the configuration it has unless the user approves. The prompter should mark
    /// the request and start on its refusing button, as for a loosening policy change.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ReloadConfiguration {
        /// The keys whose policy loosens, in the order the configuration lists them. Each
        /// carries all its changes, the loosening ones marked.
        keys: Vec<KeyPolicyChanges>,
        /// Settings outside the keys that loosen, such as `vault.cli_gate`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        settings: Vec<PolicyChange>,
        /// For an [`Ask::Passphrase`] request, the name of the key whose passphrase is
        /// asked for: one of `keys`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        passphrase_of: Option<String>,
        /// The daemon wrote no file yet: it asks whether to add the first vault, on the
        /// request of the window or `vault keepass create --save`, to a configuration that
        /// names none. `settings` holds that vault alone.
        ///
        /// Added in version 1 of the contract without a change of number: a prompter older
        /// than this field fails to read a request that sets it, which counts as a denial.
        #[serde(default, skip_serializing_if = "is_false")]
        first_vault: bool,
    },
    /// Save the login item in the subject to the vault: a new item, or changes to one.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    SaveLogin {
        /// True for a new item.
        #[serde(default, skip_serializing_if = "is_false")]
        new: bool,
        /// What a new item holds, or what changes in an existing one, in order. Values
        /// only where they are not secret.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changes: Vec<LoginChange>,
    },
    /// Move the item in the subject to the vault's trash, from where the web vault can
    /// restore it.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    TrashItem,
    /// Start the program in the subject with the values of these fields in its
    /// environment. One approval releases all of them.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RunProgram {
        /// What the program gets, in the order asked for.
        fields: Vec<ProgramField>,
    },
    /// Delete the item in the subject for good: the vault has no trash to move it to (a
    /// KeePass database with its recycle bin off), so nothing can restore it. The prompter
    /// should say so plainly and mark the request as destructive.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    DeleteItem,
    /// Save a new SSH key item, named in the subject, to the vault. The agent serves the
    /// key once it is saved.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    SaveSshKey {
        /// The key type in words: `ED25519`, `RSA 3072`.
        algorithm: String,
        /// The `SHA256:` fingerprint of an imported key; `None` for a key the daemon
        /// generates once the user approves, which has none yet.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
        /// The policy the key will be served with, every setting of it, defaults included,
        /// in the order the configuration documents them.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        policy: Vec<PolicySetting>,
        /// The folder the item goes in, as the vault names it; `None` for no folder, which
        /// shows no line. A prompter older than the field shows none either.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
    },
    /// Save the secure note, card or identity in the subject to the vault: a new item, or
    /// changes to one. As [`Action::SaveLogin`], for the other item types.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    SaveItem {
        /// What kind of item it is.
        kind: ItemKind,
        /// True for a new item.
        #[serde(default, skip_serializing_if = "is_false")]
        new: bool,
        /// As for [`Action::SaveLogin`]. A card number shows as its last four digits only.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changes: Vec<LoginChange>,
    },
    /// Bring the item in the subject back from the vault's trash.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RestoreItem,
    /// Bring the SSH key item in the subject back from the vault's trash. The agent serves
    /// its key again once it is restored, under the policy shown.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RestoreSshKey {
        /// The key type in words: `ED25519`, `RSA 3072`.
        algorithm: String,
        /// The `SHA256:` fingerprint of the key.
        fingerprint: String,
        /// The policy the key will be served with, as for [`Action::SaveSshKey`]: every
        /// setting, defaults and the configuration's tightening included.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        policy: Vec<PolicySetting>,
    },
    /// Turn on quick unlock of the vault in the subject: after the master password, the
    /// system's own check (Windows Hello) opens the vault too, for `max_age_seconds` after
    /// each time the password did. The prompter shows what the user gives up for it, and
    /// the request carries a [`QuickUnlock`] in [`QuickUnlockMode::Enrol`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    EnableQuickUnlock {
        /// How long quick unlock works after the master password last opened the vault.
        max_age_seconds: u64,
        /// The master password comes first after the agent restarts
        /// (`quick_unlock_after_restart = false`). Omitted when false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        password_after_restart: bool,
        /// The Touch ID key also opens with the Mac's login password
        /// (`quick_unlock_login_password = true`): the dialog then says that anyone who
        /// knows it unlocks the vault, and that a new fingerprint no longer turns quick
        /// unlock off. Omitted when false, and ignored by a prompter that runs Windows
        /// Hello.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        login_password: bool,
    },
    /// Approve `sources`, vault sources the configuration baseline does not name, on the
    /// master password of the vault in the subject: the one whose key verified the
    /// baseline. Asked only at a client's terminal, on a device with no dialog; a prompter
    /// that is asked it anyway shows what it would approve, and nothing about it differs
    /// from any other approval of a source.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ApproveVaultSources {
        /// Every vault the answer approves, in the order the configuration names them.
        sources: Vec<VaultSourceApproval>,
    },
    /// Create the KeePass database in the subject, a file that does not exist yet, under
    /// the password the request asks for ([`Ask::NewPassword`]).
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    CreateDatabase {
        /// The key file the database will also need, when it takes one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
        /// The key file does not exist yet: the daemon makes it.
        #[serde(default, skip_serializing_if = "is_false")]
        key_file_new: bool,
        /// The key derivation the file is saved with, in words.
        key_derivation: String,
    },
    /// Change the master key of the KeePass database in the subject. The daemon asks the
    /// current master password first ([`Ask::MasterPassword`]), then a new one
    /// ([`Ask::NewPassword`]) unless the password stays. After the change the old key no
    /// longer opens the file, and quick unlock is turned off.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ChangeMasterKey {
        /// The master password changes.
        #[serde(default, skip_serializing_if = "is_false")]
        new_password: bool,
        /// The key file the database will need from now on, when it changes to one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<String>,
        /// That key file does not exist yet: the daemon makes it.
        #[serde(default, skip_serializing_if = "is_false")]
        key_file_new: bool,
        /// The database will need no key file any more.
        #[serde(default, skip_serializing_if = "is_false")]
        remove_key_file: bool,
    },
    /// Move the item in the subject from vault `from` to vault `to`: the daemon writes it
    /// as a new item into `to`, reads it back, then moves the original to the trash of
    /// `from`. One approval covers both writes.
    ///
    /// With `into`, it merges into that item of `to` instead: `changes` then lists what the
    /// target item gains or changes, by name and never by value.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action, or than `into`, fails to read the request, which counts as a denial:
    /// it never shows a merge as a move to a new item.
    MoveItem {
        /// The vault the item leaves, by its name in the configuration.
        from: String,
        /// The vault it goes to.
        to: String,
        /// The item of `to` the move merges into, by its name; absent for a new item.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        into: Option<String>,
        /// What the new item holds, as for a new item of [`Action::SaveLogin`]: values only
        /// where they are not secret.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        changes: Vec<LoginChange>,
        /// What stays behind with the original, in the trash of `from`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        left_behind: Vec<LeftBehind>,
        /// `from` has no trash (a KeePass database with its recycle bin off): the original
        /// is deleted for good once the copy reads back. The prompter should say so and mark
        /// the request as destructive.
        #[serde(default, skip_serializing_if = "is_false")]
        deletes_for_good: bool,
        /// `to` asks less before it releases a secret than `from` does (its `cli_gate`): the
        /// item ends up less guarded. The prompter should mark it, as a loosening.
        #[serde(default, skip_serializing_if = "is_false")]
        looser: bool,
    },
    /// Rename the folder in the subject. Its items and subfolders stay in it.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RenameFolder {
        /// The new name, one name and not a path.
        to: String,
    },
    /// Move the folder in the subject, with everything in it, into another folder or to the
    /// top level.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    MoveFolder {
        /// The folder it goes into, as the subject names a folder; `None` for the top level.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        into: Option<String>,
    },
    /// Move the folder in the subject to the database's recycle bin, with everything in it,
    /// from where it can be restored.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    TrashFolder {
        /// How many items the folder and the folders under it hold.
        items: u32,
    },
    /// Delete the folder in the subject for good, with everything in it: the database has
    /// no recycle bin turned on to move it to, so nothing can restore it. The prompter
    /// should say so plainly and mark the request as destructive, as for
    /// [`Action::DeleteItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    DeleteFolder {
        /// How many items the folder and the folders under it hold.
        items: u32,
    },
    /// Make the folder in the subject.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    CreateFolder,
    /// Delete the folder in the subject from a Bitwarden account. Its items stay, in no
    /// folder; the folder itself cannot be restored, which the prompter should mark.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    DeleteFolderKeepingItems {
        /// How many items the folder holds.
        items: u32,
    },
    /// Bring the folder in the subject back from the recycle bin, with everything in it.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RestoreFolder {
        /// How many items the folder and the folders under it hold.
        items: u32,
    },
    /// Delete everything in the recycle bin of the KeePass database in the subject, for
    /// good: nothing can restore it afterwards. The prompter should say plainly how many
    /// items and folders go, and mark the request as destructive, as for
    /// [`Action::DeleteItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    EmptyTrash {
        /// How many items the bin holds, those in its folders included.
        items: u32,
        /// How many folders the bin holds, those in its folders included.
        folders: u32,
    },
    /// Bring an earlier version of the item in the subject back: the item takes its fields,
    /// and the item as it is now goes into its history. The prompter lists the fields that
    /// change, never their values: an old password is not shown.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RestoreHistory {
        /// The version, 1 for the oldest.
        number: u32,
        /// When it was saved, in words, in UTC; absent when the file does not say.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<String>,
        /// The fields that change, in words: `password`, `notes`, `field pin`. Never a value.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fields: Vec<String>,
    },
    /// Delete earlier versions of the item in the subject for good: one, or all of them. The
    /// passwords in them go too, and nothing brings them back. The prompter marks the
    /// request as destructive, as for [`Action::DeleteItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    RemoveHistory {
        /// The version, 1 for the oldest; absent when every version goes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        number: Option<u32>,
        /// How many versions go.
        versions: u32,
        /// When the one version was saved, as for [`Action::RestoreHistory`]; absent for
        /// all of them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        saved: Option<String>,
    },
    /// Change the settings of the KeePass database in the subject: its key derivation,
    /// cipher, compression, name, description, recycle bin or history limits. Each change
    /// is a [`PolicyChange`] whose `setting` is one of `name`, `description`, `cipher`,
    /// `compression`, `key-derivation`, `recycle-bin`, `recycle-bin-group`,
    /// `history-max-items` and `history-max-size`, with its value before and after in words. A change with
    /// `loosens` makes the master password cheaper to guess: the prompter marks it and
    /// starts on its refusing button, and the daemon asks for the master password then.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ChangeDatabaseSettings {
        /// The settings that change, in the order of the list above.
        changes: Vec<PolicyChange>,
    },
    /// Make the TPM key named in the subject: a key whose private half is made in the
    /// computer's TPM and never leaves it. The subject carries no fingerprint yet.
    ///
    /// With [`Ask::Pin`] the dialog takes the PIN the key will want for each signature: first
    /// as [`Action::CreateTpmKey::pin`], then asked again with
    /// [`Action::CreateTpmKey::confirming_pin`] so that a typo does not lock the key behind a
    /// PIN nobody knows. With [`Ask::Confirm`] the key has no PIN.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    CreateTpmKey {
        /// The key will want a PIN.
        #[serde(default, skip_serializing_if = "is_false")]
        pin: bool,
        /// The dialog asks the PIN a second time, to check it against the first.
        #[serde(default, skip_serializing_if = "is_false")]
        confirming_pin: bool,
    },
    /// Unlock the vault in the subject with the PIN of its quick unlock, asked with
    /// [`Ask::Pin`]. Closing the dialog leaves the master password, which the daemon asks
    /// for next.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    UnlockWithPin,
    /// Choose the PIN of the quick unlock being turned on for the vault in the subject,
    /// asked with [`Ask::Pin`], first and then again to rule out a typo.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ChooseQuickUnlockPin {
        /// The dialog asks the PIN a second time, to check it against the first.
        #[serde(default, skip_serializing_if = "is_false")]
        confirming: bool,
    },
    /// Delete the TPM key in the subject from the TPM, for good: the private half cannot
    /// be made again, and a server that authorises its public half stops letting it in. The
    /// prompter marks the request as destructive, as for [`Action::DeleteItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    DeleteTpmKey {
        /// The TPM holds a key under the entry's name that is not the one the entry lists, so
        /// only the entry goes and the key stays: the request is not destructive then.
        #[serde(default, skip_serializing_if = "is_false")]
        key_stays: bool,
    },
    /// Make the Secure Enclave key named in the subject: a key whose private half is made in
    /// this Mac's Secure Enclave and never leaves it. The subject carries no fingerprint yet.
    /// `access` is what each signature will ask of the person, which the dialog says.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    CreateEnclaveKey {
        /// What each signature will ask of the person at the Mac.
        access: EnclaveAccess,
    },
    /// Remove the Secure Enclave key in the subject from the configuration. The wrapped key
    /// is only an entry's text, so a copy of that text still gives the key back on this Mac,
    /// and a server that authorises the public half goes on letting it in until that is
    /// removed there. The prompter marks the request as destructive, as for
    /// [`Action::DeleteItem`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    DeleteEnclaveKey,
    /// Take the password of the protected export file in the subject, to read it. Nothing is
    /// written by this: what the file holds is approved by [`Action::ImportItems`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    OpenImport,
    /// Create every item of a file in the vault, in one write. The subject names the vault
    /// as a whole. The prompter lists the counts and what is not carried, never a value.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ImportItems {
        /// The file the items are read from.
        file: String,
        /// What is created.
        counts: TransferCounts,
        /// What the vault does not get.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        left_out: Vec<TransferLeft>,
    },
    /// Write the items of the vault to a file. The subject names the vault as a whole. The
    /// prompter lists the counts and what the file does not get, never a value, and warns
    /// when the file is not encrypted.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ExportItems {
        /// The file written.
        file: String,
        /// Whether anyone who can read the file can read every secret in it.
        unencrypted: bool,
        /// What the file holds.
        counts: TransferCounts,
        /// What the file does not get.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        left_out: Vec<TransferLeft>,
    },
    /// Choose the password that protects the export file in the subject, approved by
    /// [`Action::ExportItems`].
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this action fails to read the request, which counts as a denial.
    ExportPassword,
}

/// The SSH user certificate an [`Action::SshLogin`] presents. The daemon has not verified
/// the authority's signature, and the texts are whatever the authority wrote, so a prompter
/// shows them as untrusted text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct LoginCertificate {
    /// The key id the authority gave the certificate.
    pub key_id: String,
    /// The user names the certificate is good for. Empty means any user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub principals: Vec<String>,
    /// When the certificate ends, in seconds since the Unix epoch. Absent for one that does
    /// not end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_before: Option<u64>,
    /// The certificate came from the client and is not the one chaveiro serves for the
    /// key, as with a `CertificateFile` of `ssh`. Left out when it is the served one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub client_presented: bool,
}

/// The item types of an [`Action::SaveItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ItemKind {
    /// A secure note.
    SecureNote,
    /// A payment card.
    Card,
    /// A person's details.
    Identity,
    /// An SSH key item, for an edit of its name, folder, notes and policy; never its key.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this kind fails to read the request, which counts as a denial.
    SshKey,
}

/// One setting of a policy, as the configuration writes it: `gate` = `confirm`, `origins`
/// = `[local, wsl]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PolicySetting {
    /// The setting: `gate`, `retain`, `origins` and so on.
    pub setting: String,
    /// Its value.
    pub value: String,
    /// The value asks for less or answers more places than the daemon's default for such a
    /// key, judged as a policy edit from that default would be.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub caution: bool,
}

/// One thing an [`Action::SaveLogin`] writes. The non-secret values come with it, so the
/// user approves what is written rather than which fields; a secret is named only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "kebab-case", deny_unknown_fields)]
pub enum LoginChange {
    /// The item gets this name.
    Rename {
        /// The new name.
        name: String,
    },
    /// The user name becomes this; `None` removes it.
    Username {
        /// The new user name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
    },
    /// The item gains this URI.
    UriAdded {
        /// The URI.
        uri: String,
    },
    /// The item loses this URI.
    UriRemoved {
        /// The URI.
        uri: String,
    },
    /// Something whose value the dialog does not show, in words: `password`, `TOTP`,
    /// `notes`, `hidden field pin`, `field team`, `favorite`.
    Named {
        /// What it is.
        what: String,
        /// The same, as a value the prompter words in its own language, for what a move
        /// or a merge to another vault changes. Absent for the other changes, and from a
        /// daemon older than the field: `what` is then shown as it is.
        ///
        /// Added in version 1 of the contract without a change of number. [`LoginChange`]
        /// rejects fields it does not know, so a prompter built before this one fails to read
        /// a request that carries it, which counts as a denial; a daemon is shipped with the
        /// prompter that reads it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
    /// A custom field the item has takes another kind, in words: `hidden field pin, now
    /// shown`, `field team, now a checkbox`.
    FieldKind {
        /// The field and its new kind.
        what: String,
        /// The value turns from hidden to shown, on screen to anyone who opens the item.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        caution: bool,
        /// The same as values, for a prompter that words it in its own language. Absent from
        /// a daemon older than the field: `what` is then shown as it is. A prompter that does
        /// not know a part of it shows `what` too.
        ///
        /// Added in version 1 of the contract without a change of number, as `part` of
        /// [`LoginChange::Named`] was.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field: Option<FieldKindChange>,
    },
    /// A card's brand becomes this; `None` removes it.
    Brand {
        /// The new brand: `Visa`, `Mastercard`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brand: Option<String>,
    },
    /// A card's number changes. Only its last four digits travel; `None` removes it.
    CardNumber {
        /// The last four digits of the new number.
        #[serde(default, rename = "last-four", skip_serializing_if = "Option::is_none")]
        last_four: Option<String>,
    },
    /// A card's expiry becomes this, as `03/2031`, `03/?` or `?/2031` when one half is
    /// unknown; `None` removes it.
    Expiry {
        /// The new expiry.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expiry: Option<String>,
    },
    /// An identity's name, title, first, middle and last name together, becomes this;
    /// `None` removes it.
    PersonName {
        /// The new name.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// An identity's email address becomes this; `None` removes it.
    Email {
        /// The new address.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        email: Option<String>,
    },
    /// The item goes in this folder: a folder's name, or a KeePass group path such as
    /// `Work/Servers`. `None` takes it out of any folder.
    Folder {
        /// The folder.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        folder: Option<String>,
    },
    /// A setting of the policy an SSH key item carries changes, worded as an
    /// [`Action::ChangePolicy`] words it: the agent serves the key under the new policy once
    /// it is saved. A change that loosens deserves the user's attention, as there.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this change fails to read the request, which counts as a denial.
    Policy {
        /// The setting, as [`PolicyChange::setting`] names a key's.
        setting: String,
        /// Its value before, as the configuration writes it.
        from: String,
        /// Its value after.
        to: String,
        /// The new value asks for less or reaches further.
        #[serde(default, skip_serializing_if = "is_false")]
        loosens: bool,
    },
}

/// One key of an [`Action::ReloadConfiguration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct KeyPolicyChanges {
    /// Name the configuration gives the key.
    pub name: String,
    /// `SHA256:...` fingerprint of the public key.
    pub fingerprint: String,
    /// Where the key lives.
    pub source: KeySource,
    /// True for a key the daemon did not serve before. Its changes are then counted from
    /// the policy of an entry that sets nothing but its path.
    #[serde(default, skip_serializing_if = "is_false")]
    pub added: bool,
    /// The settings that change, in the order the configuration documents them.
    pub changes: Vec<PolicyChange>,
}

/// One vault of an [`Action::ApproveVaultSources`], with the source it would be approved to
/// read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct VaultSourceApproval {
    /// Name the configuration gives the vault.
    pub vault: String,
    /// What it reads, as the configuration writes it: the server and the account, or the
    /// path of the database. Whole, never cut to fit a line.
    pub identity: String,
    /// What the baseline this run verified names for the vault, in the same words: `None`
    /// for a vault it does not know.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<String>,
}

/// One setting of an [`Action::ChangePolicy`] or an [`Action::ReloadConfiguration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PolicyChange {
    /// The setting as the daemon's configuration names it: `gate`, `retain`, `max_retain`,
    /// `relock_on`, `origins`, `prompt` or `burst` for a key; a setting outside the keys,
    /// in [`Action::ReloadConfiguration::settings`], is named with its table, as in
    /// `vault.cli_gate`.
    pub setting: String,
    /// Its value before, as the configuration writes it: `confirm`, `8h`, `[local, wsl]`.
    pub from: String,
    /// Its value after.
    pub to: String,
    /// True when the new value asks for less or reaches further: a weaker gate, a longer
    /// retention, an added origin and the like.
    #[serde(default, skip_serializing_if = "is_false")]
    pub loosens: bool,
}

#[cfg(test)]
mod tests;
