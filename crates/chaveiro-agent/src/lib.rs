// SPDX-License-Identifier: GPL-3.0-or-later

//! The chaveiro daemon.
//!
//! It is the one process that holds decrypted keys. It has no window: it listens for
//! `ssh` on a socket or pipe of the user's own, decides each request with the policy in
//! `chaveiro-core`, and starts a short-lived prompter when the user has to be asked.
//!
//! - [`daemon`]: start-up and wiring.
//! - [`server`]: the ssh-agent listener.
//! - `control`: the control channel, for the CLI and the GUI.
//! - [`prompter`]: running the prompter program.
//! - [`requester`]: describing the process behind a connection.
//! - [`keys`]: loading the configured keys.
//! - [`check`]: `--check`, validating the configuration and the key files without serving.
//! - [`audit_log`]: the audit log on disk, chained by hashes so that an edit shows.
//! - [`autostart_notice`]: the warning at start about a start-at-login registration whose
//!   program is gone.
//! - [`diagnostics`]: the daemon's own log.
//! - [`vault`]: the vault account and the SSH keys it holds.
//! - [`hardening`]: keeping the daemon's memory to itself.
//! - [`helpers`]: refusing to start a dialog or a window program that changed since the
//!   daemon started.
//! - [`arguments`]: the command line.
//! - [`machine_notes`]: the machine settings the protections depend on, as notes of the
//!   status and of `--check`.

// The tests' allocator, which looks at freed memory for secrets left in it, is the one
// unsafe code of this crate, and only test builds hold it: they deny unsafe code and let
// that module opt back in.
#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]

mod acceptor;
pub mod arguments;
mod audit_chain;
pub mod audit_log;
pub mod autostart_notice;
mod baseline;
pub mod check;
mod control;
pub mod daemon;
pub mod diagnostics;
mod enclave_keys;
mod events;
mod file_keys;
pub mod hardening;
pub mod helpers;
pub mod keys;
pub mod machine_notes;
mod openssh_pipe;
mod policy_edit;
pub mod prompter;
mod reload_approval;
pub mod requester;
pub mod server;
mod settings_edit;
mod terminal;
#[cfg(test)]
mod test_support;
mod tpm_keys;
pub mod update_check;
pub mod vault;
mod vault_setup;
pub mod window;
mod wsl_listeners;

/// Seconds since 1970, 0 for a clock set before it.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn unix_now_counts_the_seconds_since_1970() {
        let seconds_of = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let before = seconds_of();
        let now = super::unix_now();
        let after = seconds_of();
        // A clock stepped back between the readings is allowed a minute.
        let slack = Duration::from_secs(60).as_secs();
        assert!(
            (before - slack..=after + slack).contains(&now),
            "(unix_now): expected seconds between {before} and {after} | received: {now}"
        );
    }
}
