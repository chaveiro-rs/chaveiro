// SPDX-License-Identifier: GPL-3.0-or-later

//! What the extension and the host say to each other.
//!
//! ```text
//! -> {"id":1,"request":"hello","oldest":1,"newest":1}
//! <- {"id":1,"response":"hello","protocol":1,"version":"0.1.0"}
//! -> {"id":2,"request":"challenge"}
//! <- {"id":2,"response":"challenge","challenge":"..."}
//! -> {"id":3,"request":"logins","proof":{...},"page":"https://example.com/login"}
//! <- {"id":3,"response":"error","code":"vault-locked","message":"..."}
//! ```
//!
//! Each request has an `id` the extension picks, and gets one answer with the same `id`.
//! The first is `hello`: the extension says the oldest and newest protocol it speaks, and
//! the host picks one or says which side is too old. A field either side does not know is
//! ignored, so only a change the other side has to understand takes a new version.
//!
//! The proof of a request signs the challenge of the port's connection to the agent. When
//! there is no agent, or it goes away or does not answer, the host says so to the request in
//! progress, if there is one, and ends the port. The extension opens another to try again.

use chaveiro_proto::{BrowserLogin, BrowserProfile, BrowserProof, SecretText};
use serde::{Deserialize, Serialize};

/// The oldest protocol version this host speaks.
pub const OLDEST_PROTOCOL: u32 = 1;
/// The newest protocol version this host speaks.
pub const NEWEST_PROTOCOL: u32 = 1;

/// One message from the extension.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Incoming {
    /// What the answer repeats.
    pub id: u32,
    /// The vault it is about; the default one without a name. `hello` and `challenge` are
    /// about none.
    pub vault: Option<String>,
    /// What is asked.
    #[serde(flatten)]
    pub request: Request,
}

/// What the extension may ask. Nothing else reaches the agent.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case")]
pub enum Request {
    /// Agrees on a protocol version. Comes before anything else.
    Hello {
        /// The oldest version the extension speaks.
        oldest: u32,
        /// The newest.
        newest: u32,
    },
    /// The bytes to sign: [`chaveiro_proto::Request::BrowserChallenge`].
    Challenge,
    /// [`chaveiro_proto::Request::BrowserPair`].
    Pair {
        /// The profile's key.
        proof: BrowserProof,
        /// What the user calls the profile.
        profile: String,
    },
    /// [`chaveiro_proto::Request::BrowserLogins`].
    Logins {
        /// The profile's key.
        proof: BrowserProof,
        /// The address of the page.
        page: String,
    },
    /// [`chaveiro_proto::Request::BrowserFill`].
    Fill {
        /// The profile's key.
        proof: BrowserProof,
        /// The address of the page.
        page: String,
        /// The item's id.
        item: String,
    },
    /// Opens the agent's dialog to unlock the vault:
    /// [`chaveiro_proto::Request::VaultUnlock`].
    Unlock,
}

/// One message to the extension.
#[derive(Debug, Serialize)]
pub struct Outgoing {
    /// The id of the request it answers; `null` for a message whose id could not be read.
    pub id: Option<u32>,
    /// The answer.
    #[serde(flatten)]
    pub response: Response,
}

/// What the host answers.
#[derive(Debug, Serialize)]
#[serde(tag = "response", rename_all = "kebab-case")]
pub enum Response {
    /// To [`Request::Hello`].
    Hello {
        /// The version both speak from here on.
        protocol: u32,
        /// The release of the host, to show the user.
        version: &'static str,
    },
    /// To [`Request::Challenge`].
    Challenge {
        /// 32 bytes, in Base64.
        challenge: String,
    },
    /// To [`Request::Pair`].
    Paired {
        /// The profile, as the agent keeps it.
        profile: BrowserProfile,
    },
    /// To [`Request::Logins`].
    Logins {
        /// The logins of the page, by name.
        logins: Vec<BrowserLogin>,
    },
    /// To [`Request::Fill`].
    Credential {
        /// The item's id.
        item: String,
        /// The user name, if the login has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// The password.
        password: SecretText,
    },
    /// To [`Request::Unlock`].
    Unlocked,
    /// To any of them.
    Error(HostError),
}

/// Why a request was not carried out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostError {
    /// The kind of failure. The extension words it for its user.
    pub code: ErrorCode,
    /// The failure in English, for a log.
    pub message: String,
    /// The agent's [`chaveiro_proto::ControlError::reason`], if it gave one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HostError {
    /// An error of kind `code`, without a reason.
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into(), reason: None }
    }
}

/// The kinds of failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorCode {
    /// The message is not one the host knows, or is too long.
    Malformed,
    /// The first message was not `hello`.
    HelloFirst,
    /// The extension speaks no version this host still does: update the extension.
    ExtensionTooOld,
    /// The host speaks no version this extension still does: update chaveiro.
    HostTooOld,
    /// Too many requests wait for an answer.
    Busy,
    /// No agent runs. The port ends.
    AgentNotRunning,
    /// An agent runs and could not be reached, or did not answer in time. The port ends.
    AgentUnreachable,
    /// The connection to the agent ended. The port ends.
    AgentDisconnected,
    /// The agent that runs is of an older release than the host: restart it.
    AgentTooOld,
    /// There is no vault, or none of the name given.
    NoVault,
    /// The vault's account is not logged in.
    VaultLoggedOut,
    /// The vault is locked. `unlock` opens the agent's dialog.
    VaultLocked,
    /// The user did not approve.
    NotApproved,
    /// The agent refuses it whatever the user says; the reason says why, such as
    /// [`chaveiro_proto::BROWSER_NOT_PAIRED_REASON`].
    NotAllowed,
    /// It was tried and failed.
    Failed,
}
