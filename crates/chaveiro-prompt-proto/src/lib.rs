// SPDX-License-Identifier: MIT OR Apache-2.0

//! Contract between a secrets daemon and the approval prompter it spawns.
//!
//! The daemon starts the prompter as a child process and talks to it over the child's
//! standard input and output in [JSON Lines](https://jsonlines.org): one JSON object per
//! line, UTF-8, `\n` terminated.
//!
//! ```text
//! daemon  -> prompter   PromptRequest             what to show and what to ask for
//! prompter -> daemon    PromptResponse            the user's decision, and the secret if asked
//! daemon  -> prompter   Verdict::Rejected         the secret was wrong: show the message, ask again
//! prompter -> daemon    PromptResponse            ...
//! daemon  -> prompter   Verdict::Accepted         done: close and exit 0
//! ```
//!
//! Rules a prompter must follow:
//!
//! - Show nothing the request does not contain, and send nothing but responses on stdout.
//! - Treat end of input, [`Verdict::Cancelled`] or the timeout as the end: close and exit.
//!   While the system prompt of a [`QuickUnlock`] check is up, the timeout may wait, for
//!   [`PromptRequest::quick_unlock_extra_ms`] at most.
//! - Exit non-zero on any internal failure. The daemon counts a non-zero exit, malformed
//!   output or a missed deadline as a denial; a prompter can fail, but it cannot approve
//!   by accident.
//!
//! A prompter that exits after its first response, without waiting for a verdict, still
//! works: a wrong secret then denies the request instead of asking again.
//!
//! The types carry no behavior beyond (de)serialization, so a prompter can be written in
//! any language. [`write_message`] and [`read_message`] implement the framing for Rust.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, BufRead, Write};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub mod wiped_json;
pub mod wiped_line;

use wiped_line::LineLimit;

/// Version of the contract. A prompter refuses a request with a higher major version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest line either side accepts. A secret, a path and a few labels fit many times over.
pub const MAX_LINE_LENGTH: usize = 64 * 1024;

/// How much longer than [`PromptRequest::timeout_ms`] a prompter may keep its dialog open
/// for a request with a [`QuickUnlock`] check, in milliseconds.
///
/// The system prompt of the check (Windows Hello) has timeouts of its own, and cancelling
/// it does not always take it off the screen: a dialog that ended under it would leave a
/// prompt that approves nothing. So the dialog's timeout waits while that prompt is up, and
/// the daemon waits this much longer for such a request before it stops the prompter. A
/// login gets less: see [`PromptRequest::quick_unlock_extra_ms`].
pub const QUICK_UNLOCK_EXTRA_MS: u64 = 120_000;

/// The longest a prompter keeps the dialog of an SSH login open, its timeout and any wait
/// for a [`QuickUnlock`] check together, in milliseconds.
///
/// `sshd` gives a login 120 s by default (`LoginGraceTime`). The daemon stops a prompter
/// 5 s after the dialog's time, so a dialog that ends by this point keeps the whole login
/// under that limit, as the longest `prompt_timeout` does without a check.
pub const LOGIN_DIALOG_LIMIT_MS: u64 = 110_000;

/// What the daemon asks the user to decide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PromptRequest {
    /// Contract version, [`PROTOCOL_VERSION`].
    pub version: u32,
    /// Opaque id, echoed in the response.
    pub id: String,
    /// What the user has to provide.
    pub ask: Ask,
    /// The secret being protected.
    pub subject: Subject,
    /// What the requester wants to do with it.
    pub action: Action,
    /// Where the request came from.
    pub origin: Origin,
    /// The process that made the request, when the transport can tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<Process>,
    /// How long the secret may stay unlocked after approval. Absent when the user has no
    /// choice to make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<RetentionChoices>,
    /// When present, the prompter offers "allow this process for N seconds".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_seconds: Option<u32>,
    /// When present, the prompter also offers to let one program sign files of the action's
    /// namespace without asking for a longer time. Only with [`Action::SshSignature`].
    ///
    /// Added in version 1 of the contract without a change of number. A prompter built
    /// before it fails to read a request that carries it, which counts as a denial, so a
    /// daemon sends it only to a prompter it knows reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_session: Option<SignSessionOffer>,
    /// Where the code of an [`Ask::Code`] request comes from. Absent for other requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_source: Option<CodeSource>,
    /// The system check the prompter runs for an [`Ask::MasterPassword`] request, such as
    /// Windows Hello: to unlock without the password, or to turn that on. Absent for other
    /// requests, and wherever the daemon offers no such check.
    ///
    /// Added in version 1 of the contract without a change of number. [`PromptRequest`]
    /// rejects fields it does not know, so a prompter built before this one fails to read a
    /// request that carries it, which counts as a denial. A daemon therefore sends it only
    /// to a prompter it knows runs the check, such as the one shipped in the same release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<QuickUnlock>,
    /// One line about quick unlock that the prompter shows above the master password
    /// field of an unlock, such as why it turned off. Absent when there is nothing to say.
    ///
    /// Added in version 1 as [`PromptRequest::quick_unlock`] was, and sent only to the same
    /// prompters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock_notice: Option<String>,
    /// The name of the vault the request is about, when the daemon serves several: the
    /// prompter shows it, so the user knows which master password or which item is meant.
    /// Absent with one vault, and for a request about no vault.
    ///
    /// Added in version 1 as [`PromptRequest::quick_unlock`] was, and sent only to the
    /// prompter shipped with the daemon.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<String>,
    /// The vault the request takes a master password, a key or a new password for reads a
    /// source the configuration the user last approved does not name. The prompter says so
    /// before anything is typed and asks for a deliberate step to answer. Absent for a
    /// source the user approved and for a request about no vault.
    ///
    /// Added in version 1 of the contract without a change of number. A prompter built
    /// before it fails to read a request that carries it, which counts as a denial: a
    /// prompter that cannot show the warning cannot take the password either.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unapproved_source: Option<UnapprovedVaultSource>,
    /// For an [`Ask::Pin`] request, how many wrong PINs the key takes before it blocks, when
    /// the key said. The dialog shows it once it is low, as the last tries are the ones to be
    /// careful with. Absent for other requests.
    ///
    /// Added in version 1 of the contract without a change of number. A prompter built
    /// before it fails to read a request that carries it, which counts as a denial.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_tries_left: Option<u8>,
    /// For an [`Ask::Pin`] request, true when the device the PIN goes to does not say whether
    /// it holds the key, as with a credential made to stay hidden until the user is verified.
    /// The prompter says so, since a PIN typed for another device costs it a try. Left out of
    /// the message when false.
    ///
    /// Added in version 1 of the contract as [`PromptRequest::pin_tries_left`] was.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pin_device_may_lack_key: bool,
    /// Milliseconds the user has, counted from when the prompter receives the request. A
    /// relative value keeps the two processes independent of wall-clock adjustments.
    pub timeout_ms: u64,
}

impl PromptRequest {
    /// How much longer than [`PromptRequest::timeout_ms`] the prompter may keep this
    /// request's dialog open while the system prompt of its check is up, in milliseconds:
    /// [`QUICK_UNLOCK_EXTRA_MS`] with a [`QuickUnlock`] check, and nothing without one.
    ///
    /// For an SSH login, and for a use of a key the daemon could not name, which may be a
    /// login, only what keeps the dialog within [`LOGIN_DIALOG_LIMIT_MS`]: past it `sshd`
    /// has dropped the connection the answer was for.
    #[must_use]
    pub fn quick_unlock_extra_ms(&self) -> u64 {
        if self.quick_unlock.is_none() {
            return 0;
        }
        match self.action {
            Action::SshLogin { .. } | Action::SshUnrecognized => {
                LOGIN_DIALOG_LIMIT_MS.saturating_sub(self.timeout_ms).min(QUICK_UNLOCK_EXTRA_MS)
            }
            _ => QUICK_UNLOCK_EXTRA_MS,
        }
    }
}

/// A signing session on offer: see [`PromptRequest::sign_session`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct SignSessionOffer {
    /// How long it lasts.
    pub seconds: u32,
    /// The name of the program it covers with everything it starts, such as a shell.
    pub program: String,
}

/// What a prompter asks the system for, alongside the master password field of a request.
///
/// The system signs `challenge` with a key it keeps for the user under `credential`, once
/// the user proves presence (a face, a fingerprint, a PIN), and the signature is the
/// secret the daemon unlocks with. The prompter reports the outcome in
/// [`PromptResponse::quick_unlock`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct QuickUnlock {
    /// Whether to use the credential or make it.
    pub mode: QuickUnlockMode,
    /// The name of the system credential, such as `chaveiro-quick-unlock-1f2e3d4c5b6a7980`,
    /// or `chaveiro-<16 hex>-quick-unlock-1f2e3d4c5b6a7980` from an agent that runs with
    /// directories of its own. A prompter uses the name as given.
    pub credential: String,
    /// The bytes to sign, in base64 (standard alphabet, with padding).
    pub challenge: String,
}

/// A vault source the configuration the user last approved does not name: see
/// [`PromptRequest::unapproved_source`]. Someone who can edit the configuration file could
/// have pointed the vault at a server or a database of their own.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct UnapprovedVaultSource {
    /// The daemon's own key for the source, as the configuration writes it in full: its
    /// kind, then the server and the account, or the database path. Never sent to the
    /// prompter and empty in a request it reads. The words below are cut to fit the
    /// dialog, so two sources may read alike; an approved warning approves the source
    /// this names, and no other.
    #[serde(skip)]
    pub identity: String,
    /// What the vault reads now and what `approved` names, as the audit log records them:
    /// whole, and spelled out when the whole words read alike. Absent with `approved`.
    /// Never sent to the prompter.
    #[serde(skip)]
    pub audit_words: Option<(String, String)>,
    /// What the vault reads now, in words: the server and the account, or the database.
    pub source: String,
    /// What the vault read in the configuration the user last approved, when that one
    /// named it. Absent for a vault it did not name, and when there is no such
    /// configuration yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<String>,
    /// The configuration read at start names this source, but it has not been checked yet:
    /// an unlock checks it, and until then any program could have written it. With
    /// `approved` absent; left out of the message when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unverified: bool,
}

/// What a [`QuickUnlock`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum QuickUnlockMode {
    /// Unlock: start the check as soon as the window opens, and offer the password field
    /// once the user chooses it or the check fails.
    Unlock,
    /// Turn quick unlock on: once the user typed the master password, make a new
    /// credential, replacing an earlier one of the same name, and sign with it. The
    /// response carries both the password and the outcome.
    Enrol,
    /// Unlock, with a check the daemon runs itself (Touch ID, whose sheet needs no window
    /// of the prompter): the prompter shows a button, never starts anything on its own, and
    /// answers [`QuickUnlockAnswer::Pressed`] when it is pressed, then waits for the
    /// daemon's verdict. `credential` and `challenge` are the daemon's; the prompter runs
    /// nothing with them.
    ///
    /// Added in version 1 of the contract without a change of number, and sent only to a
    /// prompter that says it knows it.
    UnlockInDaemon,
}

/// How the system check of a [`QuickUnlock`] ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "outcome",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum QuickUnlockAnswer {
    /// The user passed and the system signed: the signature, in base64 (standard
    /// alphabet, with padding).
    Signed {
        /// The signature.
        signature: Secret,
    },
    /// The user dismissed the system prompt.
    Cancelled,
    /// The check cannot run now: no Windows Hello set up, a remote session, a locked
    /// security device.
    Unavailable {
        /// Why, in the system's words.
        reason: String,
    },
    /// The credential does not exist: it was deleted, or the system reset it.
    CredentialGone {
        /// Why.
        reason: String,
    },
    /// Anything else, without secret material.
    Failed {
        /// What went wrong.
        reason: String,
    },
    /// The user pressed the button of a [`QuickUnlockMode::UnlockInDaemon`] check. The
    /// prompter ran nothing: the daemon asks the system now, and its verdict is the
    /// outcome.
    Pressed,
}

/// What the user has to provide to approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Ask {
    /// A yes or no.
    Confirm,
    /// The passphrase of a key file. Typing it is the approval.
    Passphrase,
    /// The master password of the vault. Typing it is the approval.
    MasterPassword,
    /// A one-time code for the second step of a login. [`PromptRequest::code_source`] says
    /// where the user finds it. The code is short-lived, so the prompter may show it as it
    /// is typed.
    Code,
    /// A new password for the database in the subject. The prompter asks for it twice and
    /// sends it only once both match, so a typing slip does not lock the user out of a
    /// file nobody else can open.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this ask fails to read the request, which counts as a denial.
    NewPassword,
    /// The PIN of a security key made to verify the user. The subject is the key. Typing it
    /// is the approval, and the agent may answer with a rejection when the key does not
    /// take it, so the person tries again in the same dialog.
    ///
    /// Added in version 1 of the contract without a change of number: a prompter older
    /// than this ask fails to read the request, which counts as a denial.
    Pin,
}

impl Ask {
    /// True when the response must carry a secret.
    #[must_use]
    pub const fn needs_secret(self) -> bool {
        !matches!(self, Self::Confirm)
    }
}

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

/// What an [`Action::ImportItems`] would create, or an [`Action::ExportItems`] writes,
/// counted.
///
/// Added in version 1 of the contract without a change of number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TransferCounts {
    /// Logins.
    pub logins: u32,
    /// Secure notes.
    pub notes: u32,
    /// Cards.
    pub cards: u32,
    /// Identities.
    pub identities: u32,
    /// SSH key items.
    pub ssh_keys: u32,
    /// Folders an import makes, because the vault does not have them yet, or an export
    /// writes.
    pub new_folders: u32,
    /// Items left out because the vault has them already.
    pub duplicates: u32,
}

impl TransferCounts {
    /// How many items are created.
    #[must_use]
    pub const fn items(&self) -> u32 {
        self.logins
            .saturating_add(self.notes)
            .saturating_add(self.cards)
            .saturating_add(self.identities)
            .saturating_add(self.ssh_keys)
    }
}

/// Something an import or an export does not carry over.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransferLoss {
    /// Attached files.
    Attachments,
    /// Passkeys of a login.
    Passkeys,
    /// Earlier passwords of an item.
    PasswordHistory,
    /// The master password re-prompt of an item.
    Reprompt,
    /// A custom field linked to another field.
    LinkedField,
    /// A checkbox field, which arrives as the text `true` or `false`.
    CheckboxAsText,
    /// The favorite mark.
    Favorite,
    /// The match type of a URI.
    UriMatch,
    /// An item of an organization, which arrives as a personal one.
    Organization,
    /// An item in the trash of the exporting vault, which is not imported.
    Trashed,
    /// An item of a type chaveiro does not import.
    UnsupportedType,
    /// A column of a CSV file no field takes.
    Column,
    /// An item whose text the vault would read as a reference to another entry.
    FieldReference,
    /// An item the vault does not take.
    Refused,
    /// The `chaveiro.*` settings of an SSH key that would ask for less than the default.
    LooserPolicy,
    /// An item of an organization, which an export leaves out.
    OrganizationItem,
    /// A KeePass entry with the id of another one, which is not read.
    SharedId,
    /// A kind from a newer daemon.
    #[serde(other)]
    Other,
}

/// How many items, or columns, one [`TransferLoss`] touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct TransferLeft {
    /// What is lost.
    pub what: TransferLoss,
    /// How many items or columns it touches.
    pub count: u32,
}

/// Something of an item an [`Action::MoveItem`] does not carry to the other vault. It stays
/// with the original.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum LeftBehind {
    /// Earlier versions: an account's password history, a KeePass entry's history.
    History {
        /// How many.
        count: u32,
    },
    /// Tags of a KeePass entry.
    Tags {
        /// How many.
        count: u32,
    },
    /// The folder of an SSH key item: a new one goes in no folder.
    Folder {
        /// The folder's name, or a KeePass group path.
        folder: String,
    },
    /// The passphrase a KeePass SSH key entry keeps in its password: the key arrives
    /// without one.
    Passphrase,
    /// The date a KeePass entry expires on.
    Expiry,
    /// A KeePass entry's own auto-type settings: the new entry has the defaults.
    AutoType,
    /// A Bitwarden login's autofill on page load.
    AutofillOnPageLoad,
    /// When a Bitwarden login's password last changed: the new item dates none.
    PasswordDate,
    /// A KeePass entry's icon or custom icon.
    Icon,
    /// A KeePass entry's text or background colour.
    Colours,
    /// Data plugins keep on a KeePass entry (`CustomData`).
    PluginData,
    /// A KeePass entry's password quality check, turned off.
    QualityCheckOff,
    /// Field references other KeePass entries hold to the entry: they point at the
    /// original in the trash once it moves.
    References {
        /// How many entries hold one.
        count: u32,
    },
    /// The protected flag of a KeePass standard string: the new entry keeps it unprotected.
    Protection {
        /// The string: `Title`, `UserName`, `URL` or `Notes`.
        string: String,
    },
    /// A value of the item that moves which a merge leaves out because the user kept the one
    /// of the item it merges into. Only its name travels, never the value.
    LeftOut {
        /// What is left out, as the dialog words a field it knows: `user name`, `notes`,
        /// `field “team”` (a custom name, shown as the user wrote it).
        what: String,
        /// The same, as a value the prompter words in its own language. Absent from a daemon
        /// older than the field, and then `what` is shown as it is.
        ///
        /// Added in version 1 of the contract without a change of number. [`LeftBehind`]
        /// rejects fields it does not know, so a prompter built before this one fails to read
        /// a request that carries it, which counts as a denial; a daemon is shipped with the
        /// prompter that reads it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
    /// A secret of the item a merge goes into which the user's pick of the moved item's
    /// value overwrites, in a vault that keeps no earlier version of it: the old value is
    /// gone once the merge is written. Only its name travels, worded as for
    /// [`LeftBehind::LeftOut`].
    Replaced {
        /// The secret that is replaced: `card number`, `TOTP code`, `field “pin”`.
        what: String,
        /// The same, as for [`LeftBehind::LeftOut::part`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        part: Option<ItemPart>,
    },
}

/// A custom field that takes another kind, as values: the field as it is now, by its kind
/// and name, and the kind it becomes. For [`LoginChange::FieldKind`], beside the English
/// `what`.
///
/// Never holds the value of the field, only its name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldKindChange {
    /// The field the item has: [`ItemPart::Field`], [`ItemPart::HiddenField`] or
    /// [`ItemPart::Checkbox`], with the name as the user wrote it. Another part, or one
    /// from a newer daemon, is not worded: `what` is shown.
    pub was: ItemPart,
    /// What it becomes.
    pub now: FieldBecomes,
}

/// What kind of custom field a field becomes in an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FieldBecomes {
    /// It hides its value.
    Hidden,
    /// It is a checkbox.
    Checkbox,
    /// It shows a value it hid: anyone who opens the item then sees it.
    Shown,
    /// It is a text field that shows its value.
    TextField,
    /// A kind from a newer daemon. The `what` beside it has the words.
    #[serde(other)]
    Other,
}

/// A part of an item, named without its value: what a merge changes in the item it goes
/// into, what it leaves out or replaces, and what an edit of an item writes. The prompter
/// words it in its own language;
/// a custom field's name is the user's own text and is shown as they wrote it.
///
/// Never holds a value, only the name of the part.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "part", rename_all = "kebab-case")]
pub enum ItemPart {
    /// The user name of a login, or of an identity.
    UserName,
    /// An address of a login.
    Uri,
    /// The password of a login.
    Password,
    /// The earlier passwords of a login, which a changed password joins.
    PasswordHistory,
    /// The one-time code secret of a login.
    Totp,
    /// The notes of an item.
    Notes,
    /// Whether the item is a favourite.
    Favorite,
    /// The private key of an SSH key item.
    PrivateKey,
    /// The number of a card.
    CardNumber,
    /// The security code of a card.
    CardSecurityCode,
    /// The name on a card.
    CardholderName,
    /// The brand of a card.
    Brand,
    /// The expiry date of a card.
    ExpiryDate,
    /// An identity's title.
    Title,
    /// An identity's first name.
    FirstName,
    /// An identity's middle name.
    MiddleName,
    /// An identity's last name.
    LastName,
    /// The first line of an identity's address.
    #[serde(rename = "address-line-1")]
    AddressLine1,
    /// The second line of an identity's address.
    #[serde(rename = "address-line-2")]
    AddressLine2,
    /// The third line of an identity's address.
    #[serde(rename = "address-line-3")]
    AddressLine3,
    /// An identity's city.
    City,
    /// An identity's state.
    State,
    /// An identity's postal code.
    PostalCode,
    /// An identity's country.
    Country,
    /// An identity's company.
    Company,
    /// An identity's email address.
    Email,
    /// An identity's phone number.
    Phone,
    /// An identity's social security number.
    SocialSecurityNumber,
    /// An identity's passport number.
    PassportNumber,
    /// An identity's licence number.
    LicenceNumber,
    /// A custom field that shows its value.
    Field {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// A custom field that hides its value.
    HiddenField {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// A custom field that is a checkbox.
    Checkbox {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// The order of the URIs of a login, when an edit changes only that.
    UriOrder,
    /// The order of the custom fields of an item.
    FieldOrder,
    /// The removal of a custom field of an item.
    FieldRemoval {
        /// Its name, as the user wrote it.
        name: String,
    },
    /// An item that stops being a favorite.
    NoLongerFavorite,
    /// The policy an SSH key item carries, when an edit writes it without a setting changing.
    Policy,
    /// A part from a newer daemon. Its words are in the `what` beside it.
    #[serde(other)]
    Other,
}

/// Why the daemon did not take an answer, for the sentences a terminal words itself. The
/// English text of each is in the `message` of [`Verdict::Rejected`] beside it.
///
/// A prompter never sees this on its wire: a field it did not know would fail the verdict
/// and turn a retry into a denial. It finds the reason by the English words of the message
/// ([`Rejection::from_english`]) and words it in its own language, or shows the message as
/// it came. The daemon hands the reason itself to a terminal client, which words it in the
/// language of its user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Rejection {
    /// The passphrase of a key did not open it.
    WrongPassphrase,
    /// The master password of a vault or a database did not open it.
    WrongMasterPassword,
    /// The account or the master password of a login was wrong.
    WrongLoginSecret,
    /// The server did not take the one-time code.
    CodeNotAccepted,
    /// The answer holds no master password.
    TypeMasterPassword,
    /// The answer holds no passphrase.
    TypePassphrase,
    /// The answer holds no one-time code.
    TypeCode,
    /// The answer holds no new password.
    TypeNewPassword,
    /// The new password of a database is empty, and the database needs one.
    EmptyNewPassword,
    /// The answer holds no PIN.
    TypePin,
    /// The PIN of a security key or a TPM key did not open it, and the daemon has no count of
    /// the tries left to say (a count makes a sentence of its own, shown in English).
    WrongPin,
    /// The PIN typed is not text.
    PinNotText,
    /// The two PINs of a new TPM key differ.
    PinsDiffer,
    /// A new PIN is too short.
    PinTooShort,
    /// Too many wrong PINs were typed: the master password is left.
    TpmPinWrong,
    /// The quick unlock check answered a second time: only the master password is left.
    QuickUnlockSpent,
    /// A quick unlock opened the vault and the key's gate wants the master password too.
    SecretOwedAfterQuickUnlock,
    /// The user closed Windows Hello.
    HelloCancelled,
    /// The user closed Windows Hello while turning quick unlock on.
    HelloCancelledTryAgain,
    /// Quick unlock turned itself off because it could not be used any more.
    QuickUnlockTurnedOff,
    /// A quick unlock was asked for while it is off.
    QuickUnlockOff,
    /// The vault changed while Windows Hello was open.
    VaultChangedDuringHello,
    /// The user cancelled the Touch ID sheet.
    TouchIdCancelled,
    /// Quick unlock turned itself off because Touch ID no longer opens its key.
    TouchIdTurnedOff,
    /// The vault changed while the Touch ID sheet was open.
    VaultChangedDuringTouchId,
    /// The user closed the dialog that asked for the TPM PIN.
    TpmPinCancelled,
    /// Quick unlock turned itself off because the TPM no longer opens its secret.
    TpmPinTurnedOff,
    /// The vault changed while the TPM PIN was being asked.
    VaultChangedDuringTpmPin,
    /// The server takes no password for this account: it has to use single sign-on.
    SingleSignOnRequired,
    /// A reason from a newer daemon. Its words are in the `message` beside it.
    #[serde(other)]
    Other,
}

impl Rejection {
    /// The reason in English: the `message` the daemon sends beside it. Empty for
    /// [`Rejection::Other`], which the daemon never sends.
    #[must_use]
    pub const fn english(self) -> &'static str {
        match self {
            Self::WrongPassphrase => "Wrong passphrase. Try again.",
            Self::WrongMasterPassword => "Wrong master password. Try again.",
            Self::WrongLoginSecret => "Wrong email or master password. Try again.",
            Self::CodeNotAccepted => "That code was not accepted. Try again.",
            Self::TypeMasterPassword => "Type the master password.",
            Self::TypePassphrase => "Type the passphrase.",
            Self::TypeCode => "Type the code.",
            Self::TypeNewPassword => "Type the new password, twice.",
            Self::EmptyNewPassword => "Type a password: the database needs one.",
            Self::TypePin => "Type the PIN.",
            Self::WrongPin => "Wrong PIN. Try again.",
            Self::PinNotText => "The PIN is not text. Try again.",
            Self::PinsDiffer => "The PINs differ. Type the same PIN again.",
            Self::PinTooShort => "A PIN needs at least 6 characters.",
            Self::TpmPinWrong => "The TPM did not unlock: the PIN was wrong.",
            Self::QuickUnlockSpent => {
                "Windows Hello answered once already. Type the master password."
            }
            Self::SecretOwedAfterQuickUnlock => {
                "The vault is unlocked. This key also asks for the master password."
            }
            Self::HelloCancelled => "Windows Hello was cancelled.",
            Self::HelloCancelledTryAgain => "Windows Hello was cancelled. Try again.",
            Self::QuickUnlockTurnedOff => "Quick unlock turned off: it could not be used any more.",
            Self::QuickUnlockOff => "Quick unlock is off.",
            Self::VaultChangedDuringHello => "The vault changed while Windows Hello was open.",
            Self::TouchIdCancelled => "Touch ID was cancelled.",
            Self::TouchIdTurnedOff => {
                "Quick unlock turned off: Touch ID no longer opens its key, as after a new \
                 fingerprint. Turn it on again once unlocked."
            }
            Self::VaultChangedDuringTouchId => "The vault changed while Touch ID was open.",
            Self::TpmPinCancelled => "The TPM PIN was not typed.",
            Self::TpmPinTurnedOff => {
                "Quick unlock turned off: this TPM no longer opens its secret, as after it was \
                 cleared. Turn it on again once unlocked."
            }
            Self::VaultChangedDuringTpmPin => "The vault changed while the PIN was asked.",
            Self::SingleSignOnRequired => {
                "This account must use single sign-on. Close this dialog and run \
                 `chaveiro vault login --sso`, with your organization's identifier if the \
                 server needs one."
            }
            Self::Other => "",
        }
    }

    /// The reason whose English words are exactly `message`, if there is one.
    ///
    /// This is how a prompter words a rejection in its own language without a new field on
    /// its wire: an old prompter would refuse a [`Verdict`] with a field it does not know,
    /// and that would turn a retry into a denial. A message that is no reason's words (a
    /// sentence with a number in it, one from a newer daemon) gives `None` and is shown as
    /// it came.
    #[must_use]
    pub fn from_english(message: &str) -> Option<Self> {
        Self::KNOWN.into_iter().find(|reason| reason.english() == message)
    }

    /// Every reason a daemon sends, which is every one but [`Rejection::Other`].
    pub const KNOWN: [Self; 29] = [
        Self::WrongPassphrase,
        Self::WrongMasterPassword,
        Self::WrongLoginSecret,
        Self::CodeNotAccepted,
        Self::TypeMasterPassword,
        Self::TypePassphrase,
        Self::TypeCode,
        Self::TypeNewPassword,
        Self::EmptyNewPassword,
        Self::TypePin,
        Self::WrongPin,
        Self::PinNotText,
        Self::PinsDiffer,
        Self::PinTooShort,
        Self::TpmPinWrong,
        Self::QuickUnlockSpent,
        Self::SecretOwedAfterQuickUnlock,
        Self::HelloCancelled,
        Self::HelloCancelledTryAgain,
        Self::QuickUnlockTurnedOff,
        Self::QuickUnlockOff,
        Self::VaultChangedDuringHello,
        Self::TouchIdCancelled,
        Self::TouchIdTurnedOff,
        Self::VaultChangedDuringTouchId,
        Self::TpmPinCancelled,
        Self::TpmPinTurnedOff,
        Self::VaultChangedDuringTpmPin,
        Self::SingleSignOnRequired,
    ];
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

/// Where the user finds the code an [`Ask::Code`] request asks for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum CodeSource {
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
    /// No code is typed: after the user agrees, a security key is to be touched, and signs
    /// in to this relying party.
    SecurityKey {
        /// The server's WebAuthn relying party, which is its host.
        relying_party: String,
    },
}

/// Where a request came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Origin {
    /// A process on this machine.
    Local,
    /// A process inside WSL on this machine.
    Wsl {
        /// Distribution name, when known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        distribution: Option<String>,
    },
    /// A process on this machine in another user, PID or mount namespace than the daemon's,
    /// such as one in a container that was handed the daemon's socket. Also a process whose
    /// namespaces could not be read, which is not shown to be on the host.
    ///
    /// Added in version 1 of the contract without a change of number. [`Origin`] rejects a
    /// type it does not know, so a prompter built before this one fails to read a request
    /// that carries it, which counts as a denial. A daemon therefore sends it only to the
    /// prompter shipped in the same release.
    Container {
        /// The container, as its runtime names it, when the process's cgroup says which:
        /// `docker 3f2a9c1d4e5b`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        container: Option<String>,
        /// The first of the process's namespaces that is not the daemon's, as the kernel
        /// names it: `user:[4026532456]`. Absent when they could not be read.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        namespace: Option<String>,
    },
    /// A remote host, through agent forwarding.
    Forwarded {
        /// Name of the host the requesting process runs on, when its key resolves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
        /// `SHA256:...` fingerprint of that host's key.
        host_key_fingerprint: String,
        /// The hosts the connection passed through before reaching `host`, nearest to this
        /// machine first, each as a name or a fingerprint. Empty for a single hop.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        through: Vec<String>,
    },
    /// The client gave no way to tell local from forwarded.
    Unknown,
}

/// The requesting process and the chain that started it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Process {
    /// Process id.
    pub pid: u32,
    /// Executable name, such as `ssh` or `git.exe`.
    pub name: String,
    /// Full path of the executable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// Names of the parent, grandparent and so on, nearest first. This is what tells a
    /// login you typed from one started by an editor, a build or an automation tool.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ancestors: Vec<String>,
    /// The directory the process says it is working in, for a request to sign: the folder
    /// of the repository a Git signature is for. Absent for other requests, for a process
    /// that cannot be read, and for a forwarded request, where the local process only
    /// carries it.
    ///
    /// The process picks this directory, so it is a hint to show next to the requester's
    /// name and never a fact to decide on. A prompter must not present it as verified.
    ///
    /// Added in version 1 of the contract without a change of number. [`Process`] rejects
    /// fields it does not know, so a prompter built before this one fails to read a request
    /// that carries it, which counts as a denial. A daemon therefore sends it only to a
    /// prompter it knows reads it, such as the one shipped in the same release.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
}

/// The retention options the user may pick from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct RetentionChoices {
    /// Allowed values, shortest first: `never`, a duration such as `15m` or `8h`, or
    /// `session`.
    pub choices: Vec<String>,
    /// The value selected when the dialog opens. One of `choices`.
    pub default: String,
}

/// The user's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct PromptResponse {
    /// The id of the request being answered.
    pub id: String,
    /// Approve or deny.
    pub decision: Decision,
    /// The passphrase or master password, when the request asked for one and the user
    /// approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<Secret>,
    /// The retention the user picked, one of the offered choices. Absent means the default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retention: Option<String>,
    /// True when the user chose "allow this process for N seconds".
    #[serde(default, skip_serializing_if = "is_false")]
    pub burst: bool,
    /// True when the user chose the signing session of [`PromptRequest::sign_session`].
    ///
    /// Added in version 1 of the contract without a change of number; a prompter sends it
    /// only for a request that carried the offer.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sign_session: bool,
    /// How the system check of the request's [`PromptRequest::quick_unlock`] ended. Absent
    /// when the request had none, and for an unlock the user answered with the password.
    /// An unlock answered by the check carries no [`PromptResponse::secret`].
    ///
    /// Added in version 1 of the contract without a change of number; a prompter sends it
    /// only for a request that carried a [`QuickUnlock`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick_unlock: Option<QuickUnlockAnswer>,
}

#[expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// The user's decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Go ahead.
    Approve,
    /// Refuse.
    Deny,
}

/// The daemon's reply to a response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Verdict {
    /// The response was applied. The prompter exits.
    Accepted,
    /// The secret was wrong. The prompter shows `message` and asks again.
    Rejected {
        /// Text for the user, such as "Wrong passphrase".
        message: String,
        /// Why, for a daemon to hand to a terminal client that words it in its own language.
        /// Never on the wire to a prompter: [`Verdict`] is read and written as before, and
        /// a prompter words `message` by [`Rejection::from_english`].
        #[serde(skip)]
        reason: Option<Rejection>,
    },
    /// The request no longer needs an answer: the requester went away or the deadline
    /// passed. The prompter exits.
    Cancelled,
}

/// A passphrase or password in transit.
///
/// The buffer is wiped when the value is dropped, and `Debug` never prints it. UI toolkits
/// keep their own copies that this type cannot reach; a prompter limits their lifetime by
/// exiting as soon as the daemon accepts the response.
///
/// [`read_message`] decodes it from the line it wipes, escapes included, through
/// [`wiped_json::from_slice`]: `serde_json::from_slice` would leave the decoded text of an
/// escaped secret in a buffer it frees unwiped.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    /// Wraps `value`.
    #[must_use]
    pub const fn new(value: String) -> Self {
        Self(value)
    }

    /// The secret text.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Writes `message` as one JSON line and flushes.
///
/// The serialized line is wiped after the write, since it may hold a [`Secret`]. Its buffer
/// starts at [`MAX_LINE_LENGTH`] bytes, which a line the other side accepts never
/// outgrows; a longer one, which it refuses, moves to a larger buffer and the old one is
/// wiped.
pub fn write_message<T: Serialize>(sink: &mut impl Write, message: &T) -> io::Result<()> {
    let line = serialize_line(message)?;
    sink.write_all(&line)?;
    sink.flush()
}

/// `message` as JSON and a `\n`, in a buffer wiped when it is dropped. See
/// [`write_message`] for its size.
fn serialize_line<T: Serialize>(message: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    wiped_line::serialize(message, MAX_LINE_LENGTH)
}

/// Reads one JSON line and decodes it.
///
/// Returns `Ok(None)` when the other side closed the stream before a new line started. A
/// line longer than [`MAX_LINE_LENGTH`], a line cut short by the end of the stream, or JSON
/// of the wrong shape is an [`io::ErrorKind::InvalidData`] error that names what was
/// expected. The raw line is wiped after decoding.
///
/// `source` keeps its own copy of the bytes it buffered: to leave none of a secret behind,
/// it must wipe what it hands out, as `std::io::BufReader` does not.
pub fn read_message<T: DeserializeOwned>(source: &mut impl BufRead) -> io::Result<Option<T>> {
    let Some(line) = read_line(source)? else { return Ok(None) };
    wiped_json::from_slice(&line).map(Some).map_err(|error| {
        // serde_json errors name a line and column but never echo the input, so a secret
        // in a malformed message does not leak into logs through this path.
        invalid(format!(
            "(prompt message): expected {} | received: {error}",
            std::any::type_name::<T>().rsplit("::").next().unwrap_or("message")
        ))
    })
}

/// Reads one line, its `\n` included, into a buffer wiped when it is dropped.
///
/// The buffer holds [`MAX_LINE_LENGTH`] bytes from the start, so it never moves.
fn read_line(source: &mut impl BufRead) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let limit = LineLimit::WithNewline(MAX_LINE_LENGTH);
    wiped_line::read(source, MAX_LINE_LENGTH, limit, "prompt message")
}

fn invalid(message: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn login_request() -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "42".into(),
            ask: Ask::Passphrase,
            subject: Subject::SshKey {
                name: "infra".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshLogin {
                user: "root".into(),
                host: Some("web1.example.com".into()),
                host_key_fingerprint: Some("SHA256:host".into()),
                certificate: None,
            },
            origin: Origin::Forwarded {
                host: None,
                host_key_fingerprint: "SHA256:hop".into(),
                through: Vec::new(),
            },
            process: Some(Process {
                pid: 7,
                name: "ssh".into(),
                executable: Some("/usr/bin/ssh".into()),
                ancestors: vec!["git".into(), "bash".into()],
                working_directory: None,
            }),
            retention: Some(RetentionChoices {
                choices: vec!["never".into(), "8h".into()],
                default: "8h".into(),
            }),
            burst_seconds: Some(30),
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 90_000,
            sign_session: None,
        }
    }

    /// A check may hold a dialog two minutes past its time, except where `sshd` waits on
    /// the answer: a login, or a use the daemon could not name, stays within 110 s.
    #[test]
    fn a_check_holds_a_dialog_longer_except_past_a_logins_limit() {
        let check = QuickUnlock {
            mode: QuickUnlockMode::Unlock,
            credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
            challenge: "AAEC".into(),
        };
        let with = |action: Action, timeout_ms: u64, quick_unlock: Option<QuickUnlock>| {
            PromptRequest { action, timeout_ms, quick_unlock, ..login_request() }
        };
        let login = login_request().action;
        let signature = Action::SshSignature { namespace: "git".into() };
        let cases = [
            ("login, no check", with(login.clone(), 90_000, None), 0),
            ("login, 90 s", with(login.clone(), 90_000, Some(check.clone())), 20_000),
            ("login, 110 s", with(login.clone(), 110_000, Some(check.clone())), 0),
            ("login, 5 s", with(login, 5_000, Some(check.clone())), 105_000),
            (
                "unrecognized, 90 s",
                with(Action::SshUnrecognized, 90_000, Some(check.clone())),
                20_000,
            ),
            ("git signature, 110 s", with(signature, 110_000, Some(check.clone())), 120_000),
            ("unlock, 90 s", with(Action::Unlock, 90_000, Some(check)), QUICK_UNLOCK_EXTRA_MS),
        ];
        for (place, request, expected) in cases {
            assert_eq!(
                request.quick_unlock_extra_ms(),
                expected,
                "({place}): expected this many ms of hold past the timeout"
            );
        }
    }

    #[test]
    fn a_container_origin_has_a_stable_wire_form_and_its_parts_are_optional() {
        let named = Origin::Container {
            container: Some("docker 3f2a9c1d4e5b".into()),
            namespace: Some("user:[4026532456]".into()),
        };
        let unreadable = Origin::Container { container: None, namespace: None };
        for (origin, wire) in [
            (
                named,
                r#"{"type":"container","container":"docker 3f2a9c1d4e5b","namespace":"user:[4026532456]"}"#,
            ),
            (unreadable, r#"{"type":"container"}"#),
        ] {
            assert_eq!(serde_json::to_string(&origin).unwrap(), wire, "(origin {origin:?})");
            assert_eq!(serde_json::from_str::<Origin>(wire).unwrap(), origin, "(wire {wire})");
        }
    }

    #[test]
    fn a_security_key_is_named_on_the_wire_and_has_its_policy_in_the_file() {
        assert_eq!(serde_json::to_string(&KeySource::SecurityKey).unwrap(), r#""security-key""#);
        assert_eq!(
            serde_json::from_str::<KeySource>(r#""security-key""#).unwrap(),
            KeySource::SecurityKey
        );
        let in_file: Vec<KeySource> = [
            KeySource::File,
            KeySource::Vault,
            KeySource::SecurityKey,
            KeySource::Tpm,
            KeySource::SecureEnclave,
        ]
        .into_iter()
        .filter(|source| source.policy_is_in_file())
        .collect();
        assert_eq!(
            in_file,
            [KeySource::File, KeySource::SecurityKey, KeySource::Tpm, KeySource::SecureEnclave],
            "(sources whose policy is in the file): expected a file, a security key, a TPM key and a Secure Enclave key, not a vault"
        );
    }

    #[test]
    fn a_tpm_key_is_named_on_the_wire_and_is_a_device_key() {
        assert_eq!(serde_json::to_string(&KeySource::Tpm).unwrap(), r#""tpm""#);
        assert_eq!(serde_json::from_str::<KeySource>(r#""tpm""#).unwrap(), KeySource::Tpm);
        let devices: Vec<KeySource> = [
            KeySource::File,
            KeySource::Vault,
            KeySource::SecurityKey,
            KeySource::Tpm,
            KeySource::SecureEnclave,
        ]
        .into_iter()
        .filter(|source| source.is_device())
        .collect();
        assert_eq!(
            devices,
            [KeySource::SecurityKey, KeySource::Tpm, KeySource::SecureEnclave],
            "(sources a device signs for): expected a security key, a TPM key and a Secure Enclave key"
        );
    }

    #[test]
    fn a_secure_enclave_key_is_named_on_the_wire() {
        assert_eq!(
            serde_json::to_string(&KeySource::SecureEnclave).unwrap(),
            r#""secure-enclave""#
        );
        assert_eq!(
            serde_json::from_str::<KeySource>(r#""secure-enclave""#).unwrap(),
            KeySource::SecureEnclave
        );
    }

    #[test]
    fn secure_enclave_key_writes_have_a_stable_wire_form() {
        for (action, json) in [
            (
                Action::CreateEnclaveKey { access: EnclaveAccess::Presence },
                serde_json::json!({ "type": "create-enclave-key", "access": "presence" }),
            ),
            (
                Action::CreateEnclaveKey { access: EnclaveAccess::Biometry },
                serde_json::json!({ "type": "create-enclave-key", "access": "biometry" }),
            ),
            (Action::DeleteEnclaveKey, serde_json::json!({ "type": "delete-enclave-key" })),
        ] {
            assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
            assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
        }
    }

    #[test]
    fn request_wire_format_is_stable() {
        let json = serde_json::to_value(login_request()).unwrap();
        let expected = serde_json::json!({
            "version": 1,
            "id": "42",
            "ask": "passphrase",
            "subject": {
                "type": "ssh-key", "name": "infra", "fingerprint": "SHA256:abc",
                "algorithm": "ED25519", "source": "file"
            },
            "action": {
                "type": "ssh-login", "user": "root", "host": "web1.example.com",
                "host-key-fingerprint": "SHA256:host"
            },
            "origin": { "type": "forwarded", "host-key-fingerprint": "SHA256:hop" },
            "process": {
                "pid": 7, "name": "ssh", "executable": "/usr/bin/ssh",
                "ancestors": ["git", "bash"]
            },
            "retention": { "choices": ["never", "8h"], "default": "8h" },
            "burst-seconds": 30,
            "timeout-ms": 90000
        });
        assert_eq!(json, expected);
    }

    /// `Process` as the contract had it before `working-directory`, which a prompter built
    /// then still reads requests with.
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(rename_all = "kebab-case", deny_unknown_fields)]
    struct ProcessBeforeWorkingDirectory {
        pid: u32,
        name: String,
        #[serde(default)]
        executable: Option<String>,
        #[serde(default)]
        ancestors: Vec<String>,
    }

    fn process_in_a_folder() -> Process {
        Process {
            pid: 7,
            name: "ssh-keygen".into(),
            executable: None,
            ancestors: vec!["git".into()],
            working_directory: Some("/home/ana/chaveiro".into()),
        }
    }

    #[test]
    fn a_working_directory_has_a_stable_wire_form_and_is_omitted_when_absent() {
        let json = serde_json::to_value(process_in_a_folder()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "pid": 7, "name": "ssh-keygen", "ancestors": ["git"],
                "working-directory": "/home/ana/chaveiro"
            })
        );
        let without = Process { working_directory: None, ..process_in_a_folder() };
        let json = serde_json::to_string(&without).unwrap();
        assert!(!json.contains("working"), "(process without a folder): received: {json}");
    }

    #[test]
    fn a_request_from_before_the_working_directory_still_reads() {
        // What a daemon built before the field sends: no `working-directory` at all.
        let old = br#"{"pid":7,"name":"ssh","executable":"/usr/bin/ssh","ancestors":["git"]}"#;
        let process: Process = serde_json::from_slice(old).unwrap();
        assert_eq!(process.working_directory, None);
        assert_eq!(process.name, "ssh");
    }

    #[test]
    fn a_prompter_from_before_the_working_directory_refuses_the_field() {
        // Why a daemon withholds the field from a prompter it cannot vouch for: the old
        // `Process` rejects what it does not know, so sending it would deny the request.
        let json = serde_json::to_string(&process_in_a_folder()).unwrap();
        let error = serde_json::from_str::<ProcessBeforeWorkingDirectory>(&json).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `working-directory`"),
            "(old prompter): expected it to refuse the field | received: {error}"
        );

        let without = Process { working_directory: None, ..process_in_a_folder() };
        let json = serde_json::to_string(&without).unwrap();
        let read: ProcessBeforeWorkingDirectory = serde_json::from_str(&json).unwrap();
        assert_eq!((read.pid, read.name.as_str()), (7, "ssh-keygen"));
    }

    fn vault_unlock_with_hello() -> PromptRequest {
        PromptRequest {
            ask: Ask::MasterPassword,
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "https://vault.example.com".into(),
            },
            action: Action::Unlock,
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            quick_unlock: Some(QuickUnlock {
                mode: QuickUnlockMode::Unlock,
                credential: "chaveiro-quick-unlock-0123456789abcdef".into(),
                challenge: "AAECAw==".into(),
            }),
            ..login_request()
        }
    }

    #[test]
    fn a_quick_unlock_has_a_stable_wire_form() {
        let json = serde_json::to_value(vault_unlock_with_hello()).unwrap();
        assert_eq!(
            json["quick-unlock"],
            serde_json::json!({
                "mode": "unlock",
                "credential": "chaveiro-quick-unlock-0123456789abcdef",
                "challenge": "AAECAw=="
            })
        );
        let enable = PromptRequest {
            action: Action::EnableQuickUnlock {
                max_age_seconds: 1_209_600,
                password_after_restart: false,
                login_password: false,
            },
            quick_unlock: Some(QuickUnlock {
                mode: QuickUnlockMode::Enrol,
                ..vault_unlock_with_hello().quick_unlock.unwrap()
            }),
            ..vault_unlock_with_hello()
        };
        let json = serde_json::to_value(&enable).unwrap();
        assert_eq!(
            json["action"],
            serde_json::json!({ "type": "enable-quick-unlock", "max-age-seconds": 1_209_600 })
        );
        assert_eq!(json["quick-unlock"]["mode"], "enrol");
        let line = serde_json::to_string(&enable).unwrap();
        assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), enable);

        let without = serde_json::to_string(&login_request()).unwrap();
        assert!(!without.contains("quick"), "(request without one): received: {without}");
    }

    #[test]
    fn a_check_the_daemon_runs_has_a_stable_wire_form() {
        let touch_id = PromptRequest {
            quick_unlock: Some(QuickUnlock {
                mode: QuickUnlockMode::UnlockInDaemon,
                ..vault_unlock_with_hello().quick_unlock.unwrap()
            }),
            ..vault_unlock_with_hello()
        };
        let json = serde_json::to_value(&touch_id).unwrap();
        assert_eq!(json["quick-unlock"]["mode"], "unlock-in-daemon");
        let line = serde_json::to_string(&touch_id).unwrap();
        assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), touch_id);
    }

    #[test]
    fn a_new_database_and_a_key_change_have_a_stable_wire_form() {
        let create = PromptRequest {
            ask: Ask::NewPassword,
            subject: Subject::Database { path: "/home/ana/vault.kdbx".into() },
            action: Action::CreateDatabase {
                key_file: Some("/home/ana/vault.keyx".into()),
                key_file_new: true,
                key_derivation: "Argon2id, 10 passes, 64 MiB, 2 lanes".into(),
            },
            quick_unlock: None,
            ..login_request()
        };
        let json = serde_json::to_value(&create).unwrap();
        assert_eq!(json["ask"], "new-password");
        assert_eq!(
            json["subject"],
            serde_json::json!({ "type": "database", "path": "/home/ana/vault.kdbx" })
        );
        assert_eq!(
            json["action"],
            serde_json::json!({
                "type": "create-database",
                "key-file": "/home/ana/vault.keyx",
                "key-file-new": true,
                "key-derivation": "Argon2id, 10 passes, 64 MiB, 2 lanes"
            })
        );
        let line = serde_json::to_string(&create).unwrap();
        assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), create);
        assert!(Ask::NewPassword.needs_secret(), "(new password): expected a secret in the answer");

        let change = Action::ChangeMasterKey {
            new_password: true,
            key_file: None,
            key_file_new: false,
            remove_key_file: true,
        };
        assert_eq!(
            serde_json::to_value(&change).unwrap(),
            serde_json::json!({
                "type": "change-master-key",
                "new-password": true,
                "remove-key-file": true
            })
        );
        let only_type = serde_json::json!({ "type": "change-master-key" });
        assert_eq!(
            serde_json::from_value::<Action>(only_type).unwrap(),
            Action::ChangeMasterKey {
                new_password: false,
                key_file: None,
                key_file_new: false,
                remove_key_file: false
            }
        );
    }

    #[test]
    fn a_quick_unlock_notice_and_the_restart_rule_have_a_stable_wire_form() {
        let expired = PromptRequest {
            quick_unlock: None,
            quick_unlock_notice: Some("Quick unlock turned off after 14 days.".into()),
            ..vault_unlock_with_hello()
        };
        let json = serde_json::to_value(&expired).unwrap();
        assert_eq!(json["quick-unlock-notice"], "Quick unlock turned off after 14 days.");
        let line = serde_json::to_string(&expired).unwrap();
        assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), expired);

        let restart = Action::EnableQuickUnlock {
            max_age_seconds: 3600,
            password_after_restart: true,
            login_password: false,
        };
        assert_eq!(
            serde_json::to_value(&restart).unwrap(),
            serde_json::json!({
                "type": "enable-quick-unlock",
                "max-age-seconds": 3600,
                "password-after-restart": true
            })
        );
        let login_password = Action::EnableQuickUnlock {
            max_age_seconds: 3600,
            password_after_restart: false,
            login_password: true,
        };
        let json = serde_json::to_value(&login_password).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "enable-quick-unlock",
                "max-age-seconds": 3600,
                "login-password": true
            })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), login_password);
        let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&line).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `quick-unlock-notice`"),
            "(old prompter): expected it to refuse the notice | received: {error}"
        );
    }

    #[test]
    fn an_unapproved_vault_source_has_a_stable_wire_form_that_old_prompters_refuse() {
        let changed = PromptRequest {
            quick_unlock: None,
            unapproved_source: Some(UnapprovedVaultSource {
                source: "evil.example (ana@example.com)".into(),
                approved: Some("vault.example.com (ana@example.com)".into()),
                identity: String::new(),
                audit_words: None,
                unverified: false,
            }),
            ..vault_unlock_with_hello()
        };
        let json = serde_json::to_value(&changed).unwrap();
        assert_eq!(
            json["unapproved-source"],
            serde_json::json!({
                "source": "evil.example (ana@example.com)",
                "approved": "vault.example.com (ana@example.com)"
            })
        );
        let line = serde_json::to_string(&changed).unwrap();
        assert_eq!(serde_json::from_str::<PromptRequest>(&line).unwrap(), changed);

        let new = UnapprovedVaultSource {
            source: "~/work.kdbx".into(),
            approved: None,
            identity: String::new(),
            audit_words: None,
            unverified: false,
        };
        assert_eq!(
            serde_json::to_value(&new).unwrap(),
            serde_json::json!({ "source": "~/work.kdbx" })
        );

        let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&line).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `unapproved-source`"),
            "(old prompter): expected it to refuse the unapproved source | received: {error}"
        );
    }

    #[test]
    fn each_quick_unlock_outcome_has_a_stable_wire_form() {
        let answers = [
            (
                QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) },
                serde_json::json!({ "outcome": "signed", "signature": "c2lnbmVk" }),
            ),
            (QuickUnlockAnswer::Cancelled, serde_json::json!({ "outcome": "cancelled" })),
            (
                QuickUnlockAnswer::Unavailable { reason: "remote session".into() },
                serde_json::json!({ "outcome": "unavailable", "reason": "remote session" }),
            ),
            (
                QuickUnlockAnswer::CredentialGone { reason: "deleted".into() },
                serde_json::json!({ "outcome": "credential-gone", "reason": "deleted" }),
            ),
            (
                QuickUnlockAnswer::Failed { reason: "no camera".into() },
                serde_json::json!({ "outcome": "failed", "reason": "no camera" }),
            ),
            (QuickUnlockAnswer::Pressed, serde_json::json!({ "outcome": "pressed" })),
        ];
        for (answer, expected) in answers {
            let response = PromptResponse {
                id: "9".into(),
                decision: Decision::Approve,
                secret: None,
                retention: None,
                burst: false,
                quick_unlock: Some(answer.clone()),
                sign_session: false,
            };
            let json = serde_json::to_value(&response).unwrap();
            assert_eq!(json["quick-unlock"], expected, "(answer {answer:?})");
            let line = serde_json::to_string(&response).unwrap();
            assert_eq!(serde_json::from_str::<PromptResponse>(&line).unwrap(), response);
        }
        let signed = QuickUnlockAnswer::Signed { signature: Secret::new("c2lnbmVk".into()) };
        assert!(
            !format!("{signed:?}").contains("c2lnbmVk"),
            "(debug of a signature): expected it redacted"
        );
    }

    /// `PromptRequest` as the contract had it before `quick-unlock`.
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "kebab-case", deny_unknown_fields)]
    #[expect(dead_code, reason = "only whether it reads matters")]
    struct RequestBeforeQuickUnlock {
        version: u32,
        id: String,
        ask: Ask,
        subject: Subject,
        action: Action,
        origin: Origin,
        #[serde(default)]
        process: Option<Process>,
        #[serde(default)]
        retention: Option<RetentionChoices>,
        #[serde(default)]
        burst_seconds: Option<u32>,
        #[serde(default)]
        code_source: Option<CodeSource>,
        timeout_ms: u64,
    }

    #[test]
    fn a_prompter_from_before_quick_unlock_refuses_the_field_and_reads_the_rest() {
        let json = serde_json::to_string(&vault_unlock_with_hello()).unwrap();
        let error = serde_json::from_str::<RequestBeforeQuickUnlock>(&json).unwrap_err();
        assert!(
            error.to_string().contains("unknown field `quick-unlock`"),
            "(old prompter): expected it to refuse the field | received: {error}"
        );
        let without = PromptRequest { quick_unlock: None, ..vault_unlock_with_hello() };
        let json = serde_json::to_string(&without).unwrap();
        serde_json::from_str::<RequestBeforeQuickUnlock>(&json).unwrap();
    }

    #[test]
    fn minimal_request_omits_optional_fields() {
        let request = PromptRequest {
            ask: Ask::Confirm,
            action: Action::SshUnrecognized,
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            ..login_request()
        };
        let json = serde_json::to_string(&request).unwrap();
        assert!(!json.contains("process"), "received: {json}");
        assert!(!json.contains("retention"), "received: {json}");
        assert!(!json.contains("burst"), "received: {json}");
        assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
    }

    #[test]
    fn a_login_certificate_round_trips_and_a_login_without_one_does_not_write_it() {
        let with_certificate = PromptRequest {
            action: Action::SshLogin {
                user: "deploy".into(),
                host: None,
                host_key_fingerprint: None,
                certificate: Some(LoginCertificate {
                    key_id: "alice@example.com".into(),
                    principals: vec!["alice".into(), "deploy".into()],
                    valid_before: Some(1_796_652_000),
                    client_presented: false,
                }),
            },
            ..login_request()
        };
        let json = serde_json::to_string(&with_certificate).unwrap();
        assert!(
            json.contains(
                r#""certificate":{"key-id":"alice@example.com","principals":["alice","deploy"],"valid-before":1796652000}"#
            ),
            "(request with a certificate): expected the kebab-case certificate object | received: {json}"
        );
        assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), with_certificate);

        let without = serde_json::to_string(&login_request()).unwrap();
        assert!(
            !without.contains("certificate"),
            "(request without a certificate): expected no certificate field | received: {without}"
        );
        // A certificate for any user that never ends writes neither list nor date.
        let open = LoginCertificate {
            key_id: "ci".into(),
            principals: Vec::new(),
            valid_before: None,
            client_presented: false,
        };
        assert_eq!(serde_json::to_string(&open).unwrap(), r#"{"key-id":"ci"}"#);
        assert_eq!(serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci"}"#).unwrap(), open);
        // One the client brought says so, and only then.
        let presented = LoginCertificate { client_presented: true, ..open };
        assert_eq!(
            serde_json::to_string(&presented).unwrap(),
            r#"{"key-id":"ci","client-presented":true}"#
        );
        assert_eq!(
            serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci","client-presented":true}"#)
                .unwrap(),
            presented
        );
    }

    #[test]
    fn a_login_certificate_with_a_field_nobody_defined_is_refused() {
        let error = serde_json::from_str::<LoginCertificate>(r#"{"key-id":"ci","ca":"SHA256:x"}"#)
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("unknown field `ca`"),
            "(certificate with an extra field): expected it refused naming the field | received: {error}"
        );
    }

    #[test]
    fn messages_round_trip_through_the_line_framing() {
        let response = PromptResponse {
            id: "42".into(),
            decision: Decision::Approve,
            secret: Some(Secret::new("correct horse\n\"battery\"".into())),
            retention: Some("8h".into()),
            burst: true,
            quick_unlock: None,
            sign_session: false,
        };
        let mut stream = Vec::new();
        write_message(&mut stream, &login_request()).unwrap();
        write_message(&mut stream, &response).unwrap();
        write_message(
            &mut stream,
            &Verdict::Rejected { message: "Wrong passphrase".into(), reason: None },
        )
        .unwrap();
        // A newline inside a secret is escaped, so each message is still exactly one line.
        assert_eq!(stream.iter().filter(|byte| **byte == b'\n').count(), 3);

        let mut source = Cursor::new(stream);
        assert_eq!(read_message::<PromptRequest>(&mut source).unwrap(), Some(login_request()));
        assert_eq!(read_message::<PromptResponse>(&mut source).unwrap(), Some(response));
        assert_eq!(
            read_message::<Verdict>(&mut source).unwrap(),
            Some(Verdict::Rejected { message: "Wrong passphrase".into(), reason: None })
        );
        assert_eq!(read_message::<Verdict>(&mut source).unwrap(), None);
    }

    #[test]
    fn deny_response_is_two_fields() {
        let response = PromptResponse {
            id: "1".into(),
            decision: Decision::Deny,
            secret: None,
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        assert_eq!(serde_json::to_string(&response).unwrap(), r#"{"id":"1","decision":"deny"}"#);
    }

    #[test]
    fn unknown_fields_and_variants_are_rejected() {
        let error = read_message::<PromptResponse>(&mut Cursor::new(
            b"{\"id\":\"1\",\"decision\":\"approve\",\"extra\":true}\n".to_vec(),
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(
            error.to_string().starts_with(
                "(prompt message): expected PromptResponse | received: unknown field `extra`"
            ),
            "received: {error}"
        );

        let error = read_message::<PromptResponse>(&mut Cursor::new(
            b"{\"id\":\"1\",\"decision\":\"maybe\"}\n".to_vec(),
        ))
        .unwrap_err();
        assert!(error.to_string().contains("unknown variant `maybe`"), "received: {error}");
    }

    #[test]
    fn a_line_cut_by_end_of_stream_is_an_error_not_a_message() {
        let error =
            read_message::<Verdict>(&mut Cursor::new(b"{\"verdict\":\"accepted\"}".to_vec()))
                .unwrap_err();
        assert_eq!(
            error.to_string(),
            "(prompt message): expected a line ending in \\n | received: end of stream after 22 bytes"
        );
    }

    #[test]
    fn an_enclave_access_is_named_as_it_is_written_on_the_wire() {
        for access in [EnclaveAccess::Presence, EnclaveAccess::Biometry] {
            assert_eq!(
                serde_json::to_value(access).unwrap(),
                access.as_str(),
                "({access:?}): expected the name the wire has"
            );
        }
    }

    #[test]
    fn an_oversized_line_is_refused_before_it_is_buffered_whole() {
        let mut source = Cursor::new(vec![b'x'; MAX_LINE_LENGTH + 10]);
        let error = read_message::<Verdict>(&mut source).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("at most 65536 bytes"), "received: {error}");
    }

    #[test]
    fn a_line_of_the_limit_newline_included_is_read_and_one_byte_more_is_refused() {
        for (content, accepted) in [(MAX_LINE_LENGTH - 1, true), (MAX_LINE_LENGTH, false)] {
            let text = format!("{}\n", "x".repeat(content));
            // In one piece and a byte at a time: the limit is the line's, not a read's.
            for chunk in [text.len(), 1] {
                let mut source = io::BufReader::with_capacity(chunk, text.as_bytes());
                match read_line(&mut source) {
                    Ok(Some(line)) if accepted => assert_eq!(line.len(), MAX_LINE_LENGTH),
                    Err(error) if !accepted => assert!(
                        error.to_string().contains("expected a line of at most 65536 bytes"),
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

    #[test]
    fn a_malformed_message_error_does_not_echo_the_secret() {
        let line =
            b"{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"hunter2\",\"retention\":5}\n";
        let error = read_message::<PromptResponse>(&mut Cursor::new(line.to_vec())).unwrap_err();
        assert!(!error.to_string().contains("hunter2"), "received: {error}");
    }

    /// A stream that hands out one byte per `fill_buf`, as a pipe may when the other side
    /// writes slowly.
    struct OneByteAtATime {
        bytes: Vec<u8>,
        position: usize,
    }

    impl io::Read for OneByteAtATime {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let available = self.fill_buf()?;
            let count = available.len().min(out.len());
            out[..count].copy_from_slice(&available[..count]);
            self.consume(count);
            Ok(count)
        }
    }

    impl BufRead for OneByteAtATime {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            Ok(self.bytes.get(self.position..).unwrap_or_default().get(..1).unwrap_or_default())
        }

        fn consume(&mut self, amount: usize) {
            self.position += amount;
        }
    }

    #[test]
    fn a_line_read_in_pieces_never_moves_to_a_larger_buffer() {
        let text = format!("{{\"secret\":\"{}\"}}\n", "hunter2 ".repeat(500));
        let mut source = OneByteAtATime { bytes: text.clone().into_bytes(), position: 0 };
        let line = read_line(&mut source).unwrap().unwrap();
        assert!(line.as_slice() == text.as_bytes(), "(line): expected the bytes sent");
        assert_eq!(
            line.capacity(),
            MAX_LINE_LENGTH,
            "(line buffer): expected the capacity it started with, so no earlier buffer was \
             left unwiped | received: {}",
            line.capacity()
        );
    }

    #[test]
    fn a_long_answer_is_serialized_without_moving_to_a_larger_buffer() {
        let response = PromptResponse {
            id: "1".into(),
            decision: Decision::Approve,
            secret: Some(Secret::new("correct horse ".repeat(1000))),
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        let line = serialize_line(&response).unwrap();
        let mut expected = serde_json::to_vec(&response).unwrap();
        expected.push(b'\n');
        assert!(*line == expected, "(serialized line): expected the serde_json bytes and \\n");
        assert_eq!(
            line.capacity(),
            MAX_LINE_LENGTH,
            "(serialized line buffer): expected the capacity it started with, so no earlier \
             buffer was left unwiped | received: {}",
            line.capacity()
        );
    }

    #[test]
    fn a_secret_with_escapes_reads_back_as_it_was_written() {
        let secrets =
            ["plain", "quote \" and backslash \\", "new\nline\ttab\r\u{1}\u{1f}", "é ü 😀 /"];
        for secret in secrets {
            let response = PromptResponse {
                id: "1".into(),
                decision: Decision::Approve,
                secret: Some(Secret::new(secret.to_owned())),
                retention: None,
                burst: false,
                quick_unlock: None,
                sign_session: false,
            };
            let mut stream = Vec::new();
            write_message(&mut stream, &response).unwrap();
            let read = read_message::<PromptResponse>(&mut Cursor::new(stream)).unwrap();
            assert_eq!(read, Some(response), "(secret {secret:?}): expected it back unchanged");
        }
    }

    #[test]
    fn every_json_escape_in_a_secret_is_decoded() {
        // Escapes serde_json does not write but another prompter may.
        let line = "{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"\\/\\b\\f\\u00e9é\\ud83d\\ude00A\"}\n";
        let read = read_message::<PromptResponse>(&mut Cursor::new(line)).unwrap().unwrap();
        assert_eq!(read.secret.as_ref().map(Secret::expose), Some("/\u{8}\u{c}éé😀A"));
    }

    #[test]
    fn a_broken_escape_in_a_secret_is_an_error() {
        let line = "{\"id\":\"1\",\"decision\":\"approve\",\"secret\":\"\\ud83d\"}\n";
        let error = read_message::<PromptResponse>(&mut Cursor::new(line)).unwrap_err();
        assert!(
            error.to_string().contains("(JSON string): expected a low surrogate"),
            "(lone high surrogate): expected the decoder's error | received: {error}"
        );
    }

    #[test]
    fn a_quick_unlock_signature_with_escapes_reads_back_as_it_was_written() {
        // The answer is an internally tagged enum: serde buffers it before the variant is
        // known, which a borrowed raw value cannot pass through.
        let response = PromptResponse {
            id: "1".into(),
            decision: Decision::Approve,
            secret: None,
            retention: None,
            burst: false,
            quick_unlock: Some(QuickUnlockAnswer::Signed {
                signature: Secret::new("sig \"with\" \\ escapes\n".into()),
            }),
            sign_session: false,
        };
        let mut stream = Vec::new();
        write_message(&mut stream, &response).unwrap();
        let read = read_message::<PromptResponse>(&mut Cursor::new(stream)).unwrap();
        assert_eq!(read, Some(response), "(quick unlock signature): expected it back unchanged");
    }

    #[test]
    fn a_null_secret_reads_as_none() {
        let line = b"{\"id\":\"1\",\"decision\":\"deny\",\"secret\":null}\n";
        let read = read_message::<PromptResponse>(&mut Cursor::new(line.to_vec())).unwrap();
        assert_eq!(read.and_then(|response| response.secret), None);
    }

    #[test]
    fn secret_debug_is_redacted() {
        let secret = Secret::new("hunter2".into());
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(secret.expose(), "hunter2");
    }

    #[test]
    fn only_confirm_needs_no_secret() {
        assert!(!Ask::Confirm.needs_secret());
        assert!(Ask::Passphrase.needs_secret());
        assert!(Ask::MasterPassword.needs_secret());
        assert!(Ask::Code.needs_secret());
        assert!(Ask::Pin.needs_secret(), "(pin): expected a secret in the answer");
    }

    #[test]
    fn a_pin_request_is_named_pin_on_the_wire() {
        let request = PromptRequest { ask: Ask::Pin, ..login_request() };

        let json = serde_json::to_string(&request).unwrap();

        assert!(
            json.contains(r#""ask":"pin""#),
            "(wire form): expected ask pin | received: {json}"
        );
        assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
    }

    #[test]
    fn a_login_code_request_says_where_the_code_comes_from() {
        let request = PromptRequest {
            ask: Ask::Code,
            subject: Subject::Vault {
                account: "ana@example.com".into(),
                server: "vault.example.com".into(),
            },
            action: Action::Login,
            code_source: Some(CodeSource::Email { address: Some("a***@example.com".into()) }),
            retention: None,
            burst_seconds: None,
            ..login_request()
        };

        let json = serde_json::to_string(&request).unwrap();

        assert!(json.contains(r#""ask":"code""#), "received: {json}");
        assert!(json.contains(r#""action":{"type":"login"}"#), "received: {json}");
        assert!(
            json.contains(r#""code-source":{"type":"email","address":"a***@example.com"}"#),
            "received: {json}"
        );
        assert_eq!(serde_json::from_str::<PromptRequest>(&json).unwrap(), request);
    }

    #[test]
    fn a_policy_change_lists_each_setting_and_marks_the_loosening_ones() {
        let action = Action::ChangePolicy {
            changes: vec![
                PolicyChange {
                    setting: "gate".into(),
                    from: "confirm".into(),
                    to: "none".into(),
                    loosens: true,
                },
                PolicyChange {
                    setting: "relock_on".into(),
                    from: "[]".into(),
                    to: "[screen-lock]".into(),
                    loosens: false,
                },
            ],
        };
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "change-policy",
                "changes": [
                    { "setting": "gate", "from": "confirm", "to": "none", "loosens": true },
                    { "setting": "relock_on", "from": "[]", "to": "[screen-lock]" }
                ]
            })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
    }

    #[test]
    fn a_reload_lists_each_loosened_key_and_setting_with_a_stable_wire_form() {
        let request = PromptRequest {
            ask: Ask::Passphrase,
            subject: Subject::Configuration {
                path: "/home/ana/.config/chaveiro/config.toml".into(),
            },
            action: Action::ReloadConfiguration {
                keys: vec![KeyPolicyChanges {
                    name: "work".into(),
                    fingerprint: "SHA256:abc".into(),
                    source: KeySource::File,
                    added: false,
                    changes: vec![PolicyChange {
                        setting: "gate".into(),
                        from: "confirm".into(),
                        to: "none".into(),
                        loosens: true,
                    }],
                }],
                settings: vec![PolicyChange {
                    setting: "vault.cli_gate".into(),
                    from: "confirm".into(),
                    to: "none".into(),
                    loosens: true,
                }],
                passphrase_of: Some("work".into()),
                first_vault: false,
            },
            origin: Origin::Local,
            process: None,
            retention: None,
            burst_seconds: None,
            ..login_request()
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(
            json["subject"],
            serde_json::json!({
                "type": "configuration", "path": "/home/ana/.config/chaveiro/config.toml"
            })
        );
        assert_eq!(
            json["action"],
            serde_json::json!({
                "type": "reload-configuration",
                "keys": [{
                    "name": "work", "fingerprint": "SHA256:abc", "source": "file",
                    "changes": [
                        { "setting": "gate", "from": "confirm", "to": "none", "loosens": true }
                    ]
                }],
                "settings": [
                    { "setting": "vault.cli_gate", "from": "confirm", "to": "none", "loosens": true }
                ],
                "passphrase-of": "work"
            })
        );
        assert_eq!(serde_json::from_value::<PromptRequest>(json).unwrap(), request);
    }

    #[test]
    fn vault_writes_have_a_stable_wire_form() {
        let save = PromptRequest {
            ask: Ask::Confirm,
            subject: Subject::VaultItem { item: "GitHub".into() },
            action: Action::SaveLogin {
                new: false,
                changes: vec![
                    LoginChange::Rename { name: "GitHub work".into() },
                    LoginChange::Username { username: None },
                    LoginChange::UriAdded { uri: "https://github.com".into() },
                    LoginChange::UriRemoved { uri: "https://gist.github.com".into() },
                    LoginChange::Named { what: "password".into(), part: None },
                ],
            },
            retention: None,
            burst_seconds: None,
            ..login_request()
        };
        let json = serde_json::to_value(&save).unwrap();
        assert_eq!(json["subject"], serde_json::json!({ "type": "vault-item", "item": "GitHub" }));
        assert_eq!(
            json["action"],
            serde_json::json!({ "type": "save-login", "changes": [
                { "change": "rename", "name": "GitHub work" },
                { "change": "username" },
                { "change": "uri-added", "uri": "https://github.com" },
                { "change": "uri-removed", "uri": "https://gist.github.com" },
                { "change": "named", "what": "password" },
            ] })
        );
        assert_eq!(serde_json::from_value::<PromptRequest>(json).unwrap(), save);

        let created = Action::SaveLogin { new: true, changes: Vec::new() };
        assert_eq!(
            serde_json::to_value(&created).unwrap(),
            serde_json::json!({ "type": "save-login", "new": true })
        );
        assert_eq!(
            serde_json::to_value(Action::TrashItem).unwrap(),
            serde_json::json!({ "type": "trash-item" })
        );
        let deleted = serde_json::to_value(Action::DeleteItem).unwrap();
        assert_eq!(
            deleted,
            serde_json::json!({ "type": "delete-item" }),
            "(delete action): expected the kebab-case wire name"
        );
        assert_eq!(serde_json::from_value::<Action>(deleted).unwrap(), Action::DeleteItem);
    }

    #[test]
    fn a_move_has_a_stable_wire_form_that_leaves_out_what_is_unset() {
        let moved = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: None,
            changes: vec![LoginChange::Named { what: "password".into(), part: None }],
            left_behind: vec![
                LeftBehind::History { count: 3 },
                LeftBehind::Tags { count: 1 },
                LeftBehind::Folder { folder: "Servers".into() },
            ],
            deletes_for_good: true,
            looser: true,
        };
        let json = serde_json::to_value(&moved).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "move-item", "from": "home", "to": "work",
                "changes": [{ "change": "named", "what": "password" }],
                "left-behind": [
                    { "type": "history", "count": 3 },
                    { "type": "tags", "count": 1 },
                    { "type": "folder", "folder": "Servers" },
                ],
                "deletes-for-good": true, "looser": true,
            }),
            "(move action): expected kebab-case names"
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), moved);
        let plain = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: None,
            changes: Vec::new(),
            left_behind: Vec::new(),
            deletes_for_good: false,
            looser: false,
        };
        assert_eq!(
            serde_json::to_value(&plain).unwrap(),
            serde_json::json!({ "type": "move-item", "from": "home", "to": "work" })
        );
    }

    #[test]
    fn a_merge_names_the_item_it_goes_into_on_the_wire() {
        let merge = Action::MoveItem {
            from: "home".into(),
            to: "work".into(),
            into: Some("GitHub".into()),
            changes: vec![LoginChange::Named { what: "password".into(), part: None }],
            left_behind: Vec::new(),
            deletes_for_good: false,
            looser: false,
        };
        let json = serde_json::to_value(&merge).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "move-item", "from": "home", "to": "work", "into": "GitHub",
                "changes": [{ "change": "named", "what": "password" }],
            }),
            "(merge action): expected the target item next to the vaults"
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), merge);
    }

    /// Every part with its name on the wire.
    fn every_part_on_the_wire() -> Vec<(ItemPart, serde_json::Value)> {
        let plain = |part, name| (part, serde_json::json!({ "part": name }));
        let named =
            |part, kind, name: &str| (part, serde_json::json!({ "part": kind, "name": name }));
        vec![
            plain(ItemPart::UserName, "user-name"),
            plain(ItemPart::Uri, "uri"),
            plain(ItemPart::Password, "password"),
            plain(ItemPart::PasswordHistory, "password-history"),
            plain(ItemPart::Totp, "totp"),
            plain(ItemPart::Notes, "notes"),
            plain(ItemPart::Favorite, "favorite"),
            plain(ItemPart::PrivateKey, "private-key"),
            plain(ItemPart::CardNumber, "card-number"),
            plain(ItemPart::CardSecurityCode, "card-security-code"),
            plain(ItemPart::CardholderName, "cardholder-name"),
            plain(ItemPart::Brand, "brand"),
            plain(ItemPart::ExpiryDate, "expiry-date"),
            plain(ItemPart::Title, "title"),
            plain(ItemPart::FirstName, "first-name"),
            plain(ItemPart::MiddleName, "middle-name"),
            plain(ItemPart::LastName, "last-name"),
            plain(ItemPart::AddressLine1, "address-line-1"),
            plain(ItemPart::AddressLine2, "address-line-2"),
            plain(ItemPart::AddressLine3, "address-line-3"),
            plain(ItemPart::City, "city"),
            plain(ItemPart::State, "state"),
            plain(ItemPart::PostalCode, "postal-code"),
            plain(ItemPart::Country, "country"),
            plain(ItemPart::Company, "company"),
            plain(ItemPart::Email, "email"),
            plain(ItemPart::Phone, "phone"),
            plain(ItemPart::SocialSecurityNumber, "social-security-number"),
            plain(ItemPart::PassportNumber, "passport-number"),
            plain(ItemPart::LicenceNumber, "licence-number"),
            named(ItemPart::Field { name: "team".into() }, "field", "team"),
            named(ItemPart::HiddenField { name: "pin".into() }, "hidden-field", "pin"),
            named(ItemPart::Checkbox { name: "ok".into() }, "checkbox", "ok"),
            plain(ItemPart::UriOrder, "uri-order"),
            plain(ItemPart::FieldOrder, "field-order"),
            named(ItemPart::FieldRemoval { name: "old".into() }, "field-removal", "old"),
            plain(ItemPart::NoLongerFavorite, "no-longer-favorite"),
            plain(ItemPart::Policy, "policy"),
        ]
    }

    #[test]
    fn every_part_has_a_stable_wire_form() {
        for (part, json) in every_part_on_the_wire() {
            assert_eq!(serde_json::to_value(&part).unwrap(), json, "(wire form of {part:?})");
            assert_eq!(serde_json::from_value::<ItemPart>(json).unwrap(), part);
        }
    }

    #[test]
    fn a_part_from_a_newer_daemon_reads_as_other_and_the_words_beside_it_stay() {
        let part: ItemPart =
            serde_json::from_value(serde_json::json!({ "part": "attachments", "count": 2 }))
                .unwrap();
        assert_eq!(part, ItemPart::Other, "(unknown part): expected the catch-all variant");
        let change: LoginChange = serde_json::from_value(serde_json::json!({
            "change": "named", "what": "attachments", "part": { "part": "attachments" }
        }))
        .unwrap();
        assert_eq!(
            change,
            LoginChange::Named { what: "attachments".into(), part: Some(ItemPart::Other) },
            "(named change): expected the English words kept beside an unknown part"
        );
    }

    #[test]
    fn a_name_with_a_part_has_a_wire_form_and_one_without_reads_as_before() {
        let with_part = LoginChange::Named {
            what: "hidden field pin".into(),
            part: Some(ItemPart::HiddenField { name: "pin".into() }),
        };
        let json = serde_json::to_value(&with_part).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "change": "named", "what": "hidden field pin",
                "part": { "part": "hidden-field", "name": "pin" }
            }),
            "(named change): expected the part beside the English words"
        );
        assert_eq!(serde_json::from_value::<LoginChange>(json).unwrap(), with_part);

        // What a daemon older than the field sends.
        let older: LoginChange =
            serde_json::from_value(serde_json::json!({ "change": "named", "what": "notes" }))
                .unwrap();
        assert_eq!(older, LoginChange::Named { what: "notes".into(), part: None });
    }

    #[test]
    fn a_field_changing_kind_has_a_wire_form_and_reads_as_before_without_it() {
        let with = LoginChange::FieldKind {
            what: "hidden field pin, now shown".into(),
            caution: true,
            field: Some(FieldKindChange {
                was: ItemPart::HiddenField { name: "pin".into() },
                now: FieldBecomes::Shown,
            }),
        };
        let json = serde_json::to_value(&with).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "change": "field-kind", "what": "hidden field pin, now shown", "caution": true,
                "field": { "was": { "part": "hidden-field", "name": "pin" }, "now": "shown" }
            }),
            "(field-kind change): expected the values beside the English words"
        );
        assert_eq!(serde_json::from_value::<LoginChange>(json).unwrap(), with);

        // What a daemon older than the values sends.
        let older: LoginChange = serde_json::from_value(serde_json::json!({
            "change": "field-kind", "what": "field team, now a checkbox"
        }))
        .unwrap();
        assert_eq!(
            older,
            LoginChange::FieldKind {
                what: "field team, now a checkbox".into(),
                caution: false,
                field: None
            }
        );

        // A kind from a newer daemon reads as `Other`, with the English words beside it.
        let newer: LoginChange = serde_json::from_value(serde_json::json!({
            "change": "field-kind", "what": "field team, now linked",
            "field": { "was": { "part": "field", "name": "team" }, "now": "linked" }
        }))
        .unwrap();
        assert_eq!(
            newer,
            LoginChange::FieldKind {
                what: "field team, now linked".into(),
                caution: false,
                field: Some(FieldKindChange {
                    was: ItemPart::Field { name: "team".into() },
                    now: FieldBecomes::Other
                }),
            }
        );
    }

    /// #397, a mixed install: what a prompter written before the parts and the reasons does
    /// with the lines of a daemon that sends them. The shapes below are the contract as it
    /// stood, with the same `deny_unknown_fields` the real types have.
    ///
    /// - A verdict line is the line it always was: a refusal to try again stays a retry.
    /// - A change without a part is the line it always was, so a request that names nothing
    ///   with a part is read.
    /// - A change with a part is refused, which ends the dialog as a denial: the prompter
    ///   and the daemon ship together, and a daemon older than its prompter sends none.
    #[test]
    fn a_prompter_before_the_parts_reads_what_it_always_read_and_refuses_a_part() {
        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(tag = "verdict", rename_all = "kebab-case", deny_unknown_fields)]
        enum VerdictBefore {
            Accepted,
            Rejected { message: String },
            Cancelled,
        }
        #[derive(Debug, PartialEq, Deserialize)]
        #[serde(tag = "change", rename_all = "kebab-case", deny_unknown_fields)]
        enum ChangeBefore {
            Named {
                what: String,
            },
            FieldKind {
                what: String,
                #[serde(default)]
                caution: bool,
            },
        }

        let rejected = Verdict::Rejected {
            message: Rejection::WrongMasterPassword.english().into(),
            reason: Some(Rejection::WrongMasterPassword),
        };
        let line = serde_json::to_string(&rejected).unwrap();
        assert_eq!(
            serde_json::from_str::<VerdictBefore>(&line).unwrap(),
            VerdictBefore::Rejected { message: "Wrong master password. Try again.".into() },
            "(verdict line read by an older prompter): expected a retry"
        );

        let without =
            serde_json::to_string(&LoginChange::Named { what: "notes".into(), part: None })
                .unwrap();
        assert_eq!(
            serde_json::from_str::<ChangeBefore>(&without).unwrap(),
            ChangeBefore::Named { what: "notes".into() },
            "(change without a part read by an older prompter)"
        );

        let with = serde_json::to_string(&LoginChange::Named {
            what: "notes".into(),
            part: Some(ItemPart::Notes),
        })
        .unwrap();
        let refused = serde_json::from_str::<ChangeBefore>(&with).unwrap_err().to_string();
        assert!(
            refused.contains("unknown field `part`"),
            "(change with a part read by an older prompter): expected it refused for the part | received: {refused}"
        );

        // A field-kind line without its values is the line it always was; with them, it is
        // refused for the new field, as a part is.
        let field_kind = |field| LoginChange::FieldKind {
            what: "field team, now a checkbox".into(),
            caution: false,
            field,
        };
        assert_eq!(
            serde_json::from_str::<ChangeBefore>(
                &serde_json::to_string(&field_kind(None)).unwrap()
            )
            .unwrap(),
            ChangeBefore::FieldKind { what: "field team, now a checkbox".into(), caution: false },
            "(field-kind change without values read by an older prompter)"
        );
        let refused = serde_json::from_str::<ChangeBefore>(
            &serde_json::to_string(&field_kind(Some(FieldKindChange {
                was: ItemPart::Field { name: "team".into() },
                now: FieldBecomes::Checkbox,
            })))
            .unwrap(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            refused.contains("unknown field `field`"),
            "(field-kind change with values read by an older prompter): expected it refused for the values | received: {refused}"
        );
    }

    #[test]
    fn what_a_merge_leaves_out_or_replaces_has_a_part_on_the_wire() {
        let left_out = LeftBehind::LeftOut {
            what: "field \u{201c}team\u{201d}".into(),
            part: Some(ItemPart::Field { name: "team".into() }),
        };
        let json = serde_json::to_value(&left_out).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "type": "left-out", "what": "field \u{201c}team\u{201d}",
                "part": { "part": "field", "name": "team" }
            })
        );
        assert_eq!(serde_json::from_value::<LeftBehind>(json).unwrap(), left_out);
        let replaced = LeftBehind::Replaced { what: "card number".into(), part: None };
        let json = serde_json::to_value(&replaced).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "replaced", "what": "card number" }),
            "(replaced): expected no part when there is none, as an older daemon sends it"
        );
        assert_eq!(serde_json::from_value::<LeftBehind>(json).unwrap(), replaced);
    }

    #[test]
    fn a_custom_field_name_travels_as_the_user_wrote_it() {
        let name = "team\n\"quoted\" \u{1b}[31m {braces}";
        let part = ItemPart::Field { name: name.into() };
        let json = serde_json::to_string(&part).unwrap();
        assert!(!json.contains('\n') && !json.contains('\u{1b}'), "(wire line): {json}");
        assert_eq!(serde_json::from_str::<ItemPart>(&json).unwrap(), part);
    }

    #[test]
    fn every_rejection_has_a_stable_wire_form_and_its_english_sentence() {
        let mut listed = 0;
        for (reason, name, english) in [
            (Rejection::WrongPassphrase, "wrong-passphrase", "Wrong passphrase. Try again."),
            (
                Rejection::WrongMasterPassword,
                "wrong-master-password",
                "Wrong master password. Try again.",
            ),
            (
                Rejection::WrongLoginSecret,
                "wrong-login-secret",
                "Wrong email or master password. Try again.",
            ),
            (
                Rejection::CodeNotAccepted,
                "code-not-accepted",
                "That code was not accepted. Try again.",
            ),
            (Rejection::TypeMasterPassword, "type-master-password", "Type the master password."),
            (Rejection::TypePassphrase, "type-passphrase", "Type the passphrase."),
            (Rejection::TypeCode, "type-code", "Type the code."),
            (Rejection::TypeNewPassword, "type-new-password", "Type the new password, twice."),
            (
                Rejection::EmptyNewPassword,
                "empty-new-password",
                "Type a password: the database needs one.",
            ),
            (Rejection::TypePin, "type-pin", "Type the PIN."),
            (Rejection::WrongPin, "wrong-pin", "Wrong PIN. Try again."),
            (Rejection::PinNotText, "pin-not-text", "The PIN is not text. Try again."),
            (Rejection::PinsDiffer, "pins-differ", "The PINs differ. Type the same PIN again."),
            (
                Rejection::QuickUnlockSpent,
                "quick-unlock-spent",
                "Windows Hello answered once already. Type the master password.",
            ),
            (
                Rejection::SecretOwedAfterQuickUnlock,
                "secret-owed-after-quick-unlock",
                "The vault is unlocked. This key also asks for the master password.",
            ),
            (Rejection::HelloCancelled, "hello-cancelled", "Windows Hello was cancelled."),
            (
                Rejection::HelloCancelledTryAgain,
                "hello-cancelled-try-again",
                "Windows Hello was cancelled. Try again.",
            ),
            (
                Rejection::QuickUnlockTurnedOff,
                "quick-unlock-turned-off",
                "Quick unlock turned off: it could not be used any more.",
            ),
            (Rejection::QuickUnlockOff, "quick-unlock-off", "Quick unlock is off."),
            (
                Rejection::VaultChangedDuringHello,
                "vault-changed-during-hello",
                "The vault changed while Windows Hello was open.",
            ),
            (Rejection::TouchIdCancelled, "touch-id-cancelled", "Touch ID was cancelled."),
            (
                Rejection::TouchIdTurnedOff,
                "touch-id-turned-off",
                "Quick unlock turned off: Touch ID no longer opens its key, as after a new \
                 fingerprint. Turn it on again once unlocked.",
            ),
            (
                Rejection::VaultChangedDuringTouchId,
                "vault-changed-during-touch-id",
                "The vault changed while Touch ID was open.",
            ),
            (Rejection::TpmPinCancelled, "tpm-pin-cancelled", "The TPM PIN was not typed."),
            (
                Rejection::TpmPinTurnedOff,
                "tpm-pin-turned-off",
                "Quick unlock turned off: this TPM no longer opens its secret, as after it was cleared. Turn it on again once unlocked.",
            ),
            (
                Rejection::VaultChangedDuringTpmPin,
                "vault-changed-during-tpm-pin",
                "The vault changed while the PIN was asked.",
            ),
            (Rejection::PinTooShort, "pin-too-short", "A PIN needs at least 6 characters."),
            (Rejection::TpmPinWrong, "tpm-pin-wrong", "The TPM did not unlock: the PIN was wrong."),
            (
                Rejection::SingleSignOnRequired,
                "single-sign-on-required",
                "This account must use single sign-on. Close this dialog and run `chaveiro vault login --sso`, with your organization's identifier if the server needs one.",
            ),
        ] {
            let json = serde_json::json!({ "reason": name });
            assert_eq!(serde_json::to_value(reason).unwrap(), json, "(wire form of {reason:?})");
            assert_eq!(serde_json::from_value::<Rejection>(json).unwrap(), reason);
            assert_eq!(reason.english(), english, "(English sentence of {reason:?})");
            assert!(
                Rejection::KNOWN.contains(&reason),
                "(Rejection::KNOWN): expected {reason:?} listed"
            );
            listed += 1;
        }
        assert_eq!(
            listed,
            Rejection::KNOWN.len(),
            "(Rejection::KNOWN): expected exactly the reasons of the table"
        );
        assert_eq!(
            serde_json::from_value::<Rejection>(serde_json::json!({ "reason": "locked-out" }))
                .unwrap(),
            Rejection::Other,
            "(unknown reason): expected the catch-all variant"
        );
    }

    /// #397: a prompter finds the reason of a message by its English words, since the reason
    /// is not on its wire.
    #[test]
    fn a_message_is_the_english_of_the_one_reason_it_says() {
        for reason in Rejection::KNOWN {
            assert_eq!(
                Rejection::from_english(reason.english()),
                Some(reason),
                "(reason of {:?})",
                reason.english()
            );
        }
        for message in
            ["", "Wrong PIN. Tries left: 7.", "Wrong passphrase.", "wrong passphrase. try again."]
        {
            assert_eq!(
                Rejection::from_english(message),
                None,
                "(reason of {message:?}): expected none for words that are no reason's"
            );
        }
    }

    #[test]
    fn a_rejection_reason_never_reaches_the_prompter() {
        let rejected = Verdict::Rejected {
            message: "Wrong passphrase. Try again.".into(),
            reason: Some(Rejection::WrongPassphrase),
        };
        assert_eq!(
            serde_json::to_string(&rejected).unwrap(),
            r#"{"verdict":"rejected","message":"Wrong passphrase. Try again."}"#,
            "(verdict line): expected the line a prompter reads, with no reason"
        );
        let read: Verdict = serde_json::from_str(
            r#"{"verdict":"rejected","message":"Wrong passphrase. Try again."}"#,
        )
        .unwrap();
        assert_eq!(
            read,
            Verdict::Rejected { message: "Wrong passphrase. Try again.".into(), reason: None }
        );
    }

    #[test]
    fn folder_writes_have_a_stable_wire_form() {
        let subject = Subject::VaultFolder { folder: "Work/Bank".into() };
        assert_eq!(
            serde_json::to_value(&subject).unwrap(),
            serde_json::json!({ "type": "vault-folder", "folder": "Work/Bank" })
        );
        for (action, json) in [
            (
                Action::RenameFolder { to: "Money".into() },
                serde_json::json!({ "type": "rename-folder", "to": "Money" }),
            ),
            (
                Action::MoveFolder { into: Some("Home".into()) },
                serde_json::json!({ "type": "move-folder", "into": "Home" }),
            ),
            (Action::MoveFolder { into: None }, serde_json::json!({ "type": "move-folder" })),
            (
                Action::DeleteFolderKeepingItems { items: 2 },
                serde_json::json!({ "type": "delete-folder-keeping-items", "items": 2 }),
            ),
            (Action::CreateFolder, serde_json::json!({ "type": "create-folder" })),
            (
                Action::TrashFolder { items: 3 },
                serde_json::json!({ "type": "trash-folder", "items": 3 }),
            ),
            (
                Action::DeleteFolder { items: 0 },
                serde_json::json!({ "type": "delete-folder", "items": 0 }),
            ),
            (
                Action::RestoreFolder { items: 2 },
                serde_json::json!({ "type": "restore-folder", "items": 2 }),
            ),
            (
                Action::SearchSecrets { words: "recovery".into() },
                serde_json::json!({ "type": "search-secrets", "words": "recovery" }),
            ),
            (
                Action::EmptyTrash { items: 4, folders: 1 },
                serde_json::json!({ "type": "empty-trash", "items": 4, "folders": 1 }),
            ),
            (
                Action::RestoreHistory {
                    number: 2,
                    saved: Some("2026-12-01 10:00:00 UTC".into()),
                    fields: vec!["password".into()],
                },
                serde_json::json!({
                    "type": "restore-history",
                    "number": 2,
                    "saved": "2026-12-01 10:00:00 UTC",
                    "fields": ["password"]
                }),
            ),
            (
                Action::RemoveHistory { number: Some(1), versions: 1, saved: None },
                serde_json::json!({ "type": "remove-history", "number": 1, "versions": 1 }),
            ),
            (
                Action::RemoveHistory { number: None, versions: 3, saved: None },
                serde_json::json!({ "type": "remove-history", "versions": 3 }),
            ),
            (
                Action::ChangeDatabaseSettings {
                    changes: vec![PolicyChange {
                        setting: "key-derivation".into(),
                        from: "Argon2id, 64 MiB, 10 iterations, parallelism 2".into(),
                        to: "Argon2id, 32 MiB, 10 iterations, parallelism 2".into(),
                        loosens: true,
                    }],
                },
                serde_json::json!({
                    "type": "change-database-settings",
                    "changes": [{
                        "setting": "key-derivation",
                        "from": "Argon2id, 64 MiB, 10 iterations, parallelism 2",
                        "to": "Argon2id, 32 MiB, 10 iterations, parallelism 2",
                        "loosens": true
                    }]
                }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
            assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
        }
    }

    #[test]
    fn browser_actions_have_a_stable_wire_form() {
        for (action, json) in [
            (
                Action::FillInBrowser {
                    site: "https://example.com".into(),
                    profile: "Firefox".into(),
                    until_locked: true,
                },
                serde_json::json!({
                    "type": "fill-in-browser",
                    "site": "https://example.com",
                    "profile": "Firefox",
                    "until-locked": true,
                }),
            ),
            (
                Action::PairBrowser { profile: "Firefox".into(), fingerprint: "SHA256:abc".into() },
                serde_json::json!({
                    "type": "pair-browser",
                    "profile": "Firefox",
                    "fingerprint": "SHA256:abc",
                }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
            assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
        }
    }

    #[test]
    fn tpm_key_writes_have_a_stable_wire_form() {
        for (action, json) in [
            (
                Action::CreateTpmKey { pin: false, confirming_pin: false },
                serde_json::json!({ "type": "create-tpm-key" }),
            ),
            (
                Action::CreateTpmKey { pin: true, confirming_pin: false },
                serde_json::json!({ "type": "create-tpm-key", "pin": true }),
            ),
            (
                Action::CreateTpmKey { pin: true, confirming_pin: true },
                serde_json::json!({ "type": "create-tpm-key", "pin": true, "confirming-pin": true }),
            ),
            (
                Action::DeleteTpmKey { key_stays: false },
                serde_json::json!({ "type": "delete-tpm-key" }),
            ),
            (
                Action::DeleteTpmKey { key_stays: true },
                serde_json::json!({ "type": "delete-tpm-key", "key-stays": true }),
            ),
        ] {
            assert_eq!(serde_json::to_value(&action).unwrap(), json, "(wire form of {action:?})");
            assert_eq!(serde_json::from_value::<Action>(json).unwrap(), action);
        }
    }

    #[test]
    fn item_type_saves_and_restore_have_a_stable_wire_form() {
        let card = Action::SaveItem {
            kind: ItemKind::Card,
            new: true,
            changes: vec![
                LoginChange::Brand { brand: Some("Visa".into()) },
                LoginChange::CardNumber { last_four: Some("1111".into()) },
                LoginChange::Expiry { expiry: Some("03/2031".into()) },
                LoginChange::Named { what: "security code".into(), part: None },
            ],
        };
        let json = serde_json::to_value(&card).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "save-item", "kind": "card", "new": true, "changes": [
                { "change": "brand", "brand": "Visa" },
                { "change": "card-number", "last-four": "1111" },
                { "change": "expiry", "expiry": "03/2031" },
                { "change": "named", "what": "security code" },
            ] })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), card);
        let identity = Action::SaveItem {
            kind: ItemKind::Identity,
            new: false,
            changes: vec![
                LoginChange::PersonName { name: Some("Dr Ana Silva".into()) },
                LoginChange::Email { email: None },
            ],
        };
        let json = serde_json::to_value(&identity).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "save-item", "kind": "identity", "changes": [
                { "change": "person-name", "name": "Dr Ana Silva" },
                { "change": "email" },
            ] })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), identity);
        assert_eq!(
            serde_json::to_value(Action::RestoreItem).unwrap(),
            serde_json::json!({ "type": "restore-item" })
        );
    }

    #[test]
    fn an_ssh_key_item_edit_carries_its_policy_changes_on_a_stable_wire_form() {
        let edit = Action::SaveItem {
            kind: ItemKind::SshKey,
            new: false,
            changes: vec![
                LoginChange::Rename { name: "laptop".into() },
                LoginChange::Policy {
                    setting: "gate".into(),
                    from: "confirm".into(),
                    to: "none".into(),
                    loosens: true,
                },
                LoginChange::Policy {
                    setting: "retain".into(),
                    from: "8h".into(),
                    to: "never".into(),
                    loosens: false,
                },
            ],
        };
        let json = serde_json::to_value(&edit).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "save-item", "kind": "ssh-key", "changes": [
                { "change": "rename", "name": "laptop" },
                { "change": "policy", "setting": "gate", "from": "confirm", "to": "none",
                    "loosens": true },
                { "change": "policy", "setting": "retain", "from": "8h", "to": "never" },
            ] })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), edit);
    }

    #[test]
    fn a_new_ssh_key_has_a_stable_wire_form() {
        let imported = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: Some("SHA256:abc".into()),
            policy: vec![
                PolicySetting { setting: "gate".into(), value: "none".into(), caution: true },
                PolicySetting { setting: "retain".into(), value: "never".into(), caution: false },
            ],
            folder: None,
        };
        let json = serde_json::to_value(&imported).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519",
                "fingerprint": "SHA256:abc",
                "policy": [{ "setting": "gate", "value": "none", "caution": true },
                    { "setting": "retain", "value": "never" }] })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), imported);
        let generated = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: None,
            policy: Vec::new(),
            folder: None,
        };
        assert_eq!(
            serde_json::to_value(generated).unwrap(),
            serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519" })
        );
    }

    #[test]
    fn a_new_ssh_key_in_a_folder_carries_the_folder_on_the_wire() {
        let filed = Action::SaveSshKey {
            algorithm: "ED25519".into(),
            fingerprint: None,
            policy: Vec::new(),
            folder: Some("Work/Servers".into()),
        };
        let json = serde_json::to_value(&filed).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "save-ssh-key", "algorithm": "ED25519",
                "folder": "Work/Servers" })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), filed);
    }

    #[test]
    fn a_restored_ssh_key_has_a_stable_wire_form() {
        let restored = Action::RestoreSshKey {
            algorithm: "ED25519".into(),
            fingerprint: "SHA256:abc".into(),
            policy: vec![PolicySetting {
                setting: "gate".into(),
                value: "none".into(),
                caution: true,
            }],
        };
        let json = serde_json::to_value(&restored).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "type": "restore-ssh-key", "algorithm": "ED25519",
                "fingerprint": "SHA256:abc",
                "policy": [{ "setting": "gate", "value": "none", "caution": true }] })
        );
        assert_eq!(serde_json::from_value::<Action>(json).unwrap(), restored);
    }

    /// What lets a new action fail closed in an older prompter: a request whose action or
    /// subject it does not know is not a request, and the daemon counts that as a denial.
    #[test]
    fn a_request_with_an_action_or_subject_this_prompter_does_not_know_is_refused() {
        let mut json = serde_json::to_value(login_request()).unwrap();
        json["action"] = serde_json::json!({ "type": "from-a-newer-daemon" });
        let line = format!("{json}\n");
        let error = read_message::<PromptRequest>(&mut Cursor::new(line.into_bytes())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
        assert!(
            error.to_string().contains("unknown variant `from-a-newer-daemon`"),
            "(action from-a-newer-daemon): expected an unknown variant error | received: {error}"
        );

        let mut json = serde_json::to_value(login_request()).unwrap();
        json["subject"] = serde_json::json!({ "type": "from-a-newer-daemon", "path": "x" });
        let line = format!("{json}\n");
        let error = read_message::<PromptRequest>(&mut Cursor::new(line.into_bytes())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "received: {error}");
    }

    #[test]
    fn code_sources_have_stable_names() {
        let cases = [
            (CodeSource::Authenticator, r#"{"type":"authenticator"}"#),
            (CodeSource::Email { address: None }, r#"{"type":"email"}"#),
            (CodeSource::NewDevice, r#"{"type":"new-device"}"#),
            (CodeSource::YubiKey, r#"{"type":"yubikey"}"#),
            (
                CodeSource::SecurityKey { relying_party: "a.example".into() },
                r#"{"type":"security-key","relying-party":"a.example"}"#,
            ),
        ];
        for (source, json) in cases {
            assert_eq!(serde_json::to_string(&source).unwrap(), json);
            assert_eq!(serde_json::from_str::<CodeSource>(json).unwrap(), source);
        }
    }
}
