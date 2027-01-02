// SPDX-License-Identifier: GPL-3.0-or-later

//! The `chaveiro` command: a client of the daemon's control channel.
//!
//! - [`api_key_input`]: reading a personal API key, never from the command line.
//! - [`autostart`]: starting the agent at login, which needs no daemon.
//! - [`cli`]: the command line.
//! - [`command_table`]: what each command takes and which part of the program carries it out.
//! - [`copy`]: `vault get --copy`, a field on the clipboard and off it again.
//! - [`force_stop`]: `stop --force`, which ends an agent that does not answer.
//! - [`hardening`]: keeping the memory of a command that handles a secret out of dumps and
//!   swap.
//! - [`browser_setup`]: `browser setup`, telling the browsers where the extension's host is.
//! - [`language`]: the language of the command, from the configuration or the system.
//! - [`offers`]: what the vault's source can do, from its status.
//! - [`password_input`]: reading the password of a login to write, never from the command
//!   line.
//! - [`run`]: carrying out a command against the daemon.
//! - [`render`]: the daemon's answers as text.
//! - [`secrets_stdin`]: `--secrets-stdin`, the secrets of a vault write from standard input.
//! - [`ssh_add`]: `ssh add`, a key file checked and written into the configuration.
//! - [`ssh_setup`]: `ssh setup --apply` and `--undo`.
//! - [`standard_input`]: standard input read without a buffer that would keep a secret.
//! - [`terminal_detail`]: the lines of the agent's question, worded in the language of the
//!   command.
//! - [`terminal_prompt`]: answering the agent's questions in the terminal.
//! - [`update`] and [`update_apply`]: looking for a newer release, downloading it and
//!   installing it.
//! - [`wsl`]: putting the listener of this install into a WSL distribution.

#![forbid(unsafe_code)]

/// The translations of the command line's text. `tr!` of this crate and of the executable
/// reads it; the executable names it as `crate::CATALOG` too.
pub static CATALOG: chaveiro_i18n::Catalog = chaveiro_i18n::catalog!("chaveiro");

#[path = "../../../shared/window-and-cli/explanation.rs"]
pub mod explanation;

pub mod api_key_input;
mod attachment;
pub mod autostart;
pub mod browser_setup;
pub mod cli;
pub mod command_table;
mod configuration_check;
pub mod copy;
#[path = "../../../shared/window-and-cli/duration.rs"]
mod duration;
pub mod force_stop;
pub mod git_credential;
pub mod hardening;
#[path = "../../../shared/window-and-cli/history_field.rs"]
mod history_field;
pub mod language;
pub mod offers;
pub mod password_input;
pub mod program_launch;
pub mod quick_unlock_input;
#[path = "../../../shared/dialog-and-cli/rejection.rs"]
mod rejection;
pub mod render;
pub mod run;
pub mod secrets_stdin;
pub mod ssh_add;
pub mod ssh_setup;
pub mod standard_input;
pub mod terminal_detail;
pub mod terminal_prompt;
#[cfg(test)]
mod test_support;
#[path = "../../../shared/dialog-and-cli/transfer_loss.rs"]
mod transfer_loss;
pub mod update;
pub mod update_apply;
pub mod wsl;
