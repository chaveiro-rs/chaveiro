// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sans-I/O ssh-agent protocol codec and sign-request analysis.
//!
//! An agent that only signs needs three things from the wire, and this crate provides them
//! with no dependencies and no `unsafe`:
//!
//! - [`read_frame`], [`Request`] and [`Response`]: framing, request decoding and reply
//!   encoding for the ssh-agent protocol.
//! - [`SignData`]: what a sign request is for. An SSH login names its user and, with
//!   OpenSSH 8.9 or later, the server's host key; an `SSHSIG` request names its namespace.
//! - [`SessionBind`]: the `session-bind@openssh.com` extension, which tells a local login
//!   from a forwarded connection.
//!
//! Requests that add keys or lock the agent are recognized but never decoded, so their
//! secrets are not copied out of the frame.
//!
//! ```
//! use chaveiro_ssh_parse::{Request, Response, read_frame};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut connection: &[u8] = &[0, 0, 0, 1, 11]; // One frame: REQUEST_IDENTITIES.
//! let mut body = Vec::new();
//! let mut reply = Vec::new();
//! while read_frame(&mut connection, &mut body)? {
//!     match Request::parse(&body)? {
//!         Request::RequestIdentities => Response::Identities(&[]).encode(&mut reply),
//!         _ => Response::Failure.encode(&mut reply),
//!     }
//! }
//! assert_eq!(reply, [0, 0, 0, 5, 12, 0, 0, 0, 0]);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod message;
mod session_bind;
mod sign_data;
pub mod wire;

pub use message::{
    Identity, MAX_FRAME_LENGTH, Mutation, Request, Response, SignFlags, is_certificate_algorithm,
    is_security_key_algorithm, key_blob_algorithm, read_frame,
};
pub use message::{SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENTC_REQUEST_IDENTITIES};
pub use session_bind::{SESSION_BIND_EXTENSION, SessionBind};
pub use sign_data::{SignData, SshSigRequest, UserAuthRequest};
pub use wire::{ParseError, ParseErrorKind};
