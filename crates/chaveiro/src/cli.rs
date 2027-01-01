// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line: what the user typed, as a [`Command`].

mod command;
mod item_options;
mod options;
mod parse;
mod ssh_key_options;
#[cfg(test)]
mod test_support;
mod usage;

pub use command::{
    AskedSecret, AutostartAction, Command, DEFAULT_LOG_LINES, DEFAULT_VAULT_FIELD, IdentitySecret,
    ItemChanges, ItemPlace, KeyFileToAdd, KeysFormat, NewItem, PasswordSource, QuickUnlockAction,
    UpdateAction, WslAction,
};
pub use parse::{Invocation, parse, parse_invocation};
pub use usage::usage;
