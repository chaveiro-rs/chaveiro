// SPDX-License-Identifier: GPL-3.0-or-later

//! The questions the daemon asks in the client's terminal, and their answers. See
//! [Asking in the client's terminal](crate#asking-in-the-clients-terminal).

use serde::{Deserialize, Serialize};

use crate::{Rejection, SecretText, TerminalDetail};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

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

#[cfg(test)]
mod tests;
