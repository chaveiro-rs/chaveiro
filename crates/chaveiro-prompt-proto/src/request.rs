// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a prompter shows and asks for: [`PromptRequest`], who made the request and the quick
//! unlock it may offer.

use serde::{Deserialize, Serialize};

use crate::action::{Action, Subject};

// For the links in the documentation.
#[cfg(doc)]
use crate::*;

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

#[cfg(test)]
mod tests;
