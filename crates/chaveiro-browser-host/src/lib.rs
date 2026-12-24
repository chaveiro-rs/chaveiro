// SPDX-License-Identifier: GPL-3.0-or-later

//! The native messaging host of the chaveiro browser extension.
//!
//! A browser starts `chaveiro-browser-host` when the extension opens a port, and speaks to
//! it on standard input and output ([`frame`]). The host turns each message it knows
//! ([`message`]) into one request on the agent's control channel ([`host`]) and the answer
//! back into a message. It decides nothing: which profile is paired, which login belongs to
//! a page and what the user is asked are the agent's to say.
//!
//! It is no way to the rest of the control channel. A message that is not one of
//! [`message::Request`] goes nowhere.

#![forbid(unsafe_code)]

pub mod frame;
pub mod host;
pub mod message;
