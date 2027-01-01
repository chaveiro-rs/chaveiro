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

mod action;
mod request;
mod response;
#[cfg(test)]
mod test_support;
mod transfer;
pub mod wiped_json;
pub mod wiped_line;
mod wire;

pub use action::{
    Action, EnclaveAccess, ItemKind, KeyPolicyChanges, KeySource, LoginCertificate, LoginChange,
    PolicyChange, PolicySetting, ProgramField, Subject, VaultSourceApproval,
};
pub use request::{
    Ask, CodeSource, LOGIN_DIALOG_LIMIT_MS, Origin, Process, PromptRequest, QUICK_UNLOCK_EXTRA_MS,
    QuickUnlock, QuickUnlockMode, RetentionChoices, SignSessionOffer, UnapprovedVaultSource,
};
pub use response::{Decision, PromptResponse, QuickUnlockAnswer, Rejection, Verdict};
pub use transfer::{
    FieldBecomes, FieldKindChange, ItemPart, LeftBehind, TransferCounts, TransferLeft, TransferLoss,
};
pub use wire::{Secret, read_message, write_message};

/// Version of the contract. A prompter refuses a request with a higher major version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Longest line either side accepts. A secret, a path and a few labels fit many times over.
pub const MAX_LINE_LENGTH: usize = 64 * 1024;
