// SPDX-License-Identifier: GPL-3.0-or-later

//! The chaveiro SSH agent, without its transports.
//!
//! This crate turns ssh-agent requests into decisions and signatures. It reads key files,
//! works out where a request came from, asks the policy engine in `chaveiro-core` what the
//! request needs, and signs. The daemon supplies the sockets, the prompter process and the
//! audit file through traits, so everything here runs in tests with named fakes.

#![forbid(unsafe_code)]

pub mod agent;
pub mod certificate;
pub mod device;
pub mod enclave;
pub mod hosts;
pub mod key;
pub mod new_key;
pub mod origin;
pub mod security_key;
pub mod sign;
pub mod tpm;
