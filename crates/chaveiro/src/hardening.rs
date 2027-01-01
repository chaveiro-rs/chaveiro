// SPDX-License-Identifier: GPL-3.0-or-later

//! Start-up hardening of the `chaveiro` command, for the commands that handle a secret: the
//! master password or passphrase typed in the terminal, the key `ssh import` decrypts here,
//! the password `vault generate` makes, the fields `vault get` releases.
//!
//! The agent, the dialog and the window do the same; see
//! [`chaveiro_platform::memory::harden_process`].

use chaveiro_platform::memory::{Hardening, HardeningScope, LockedMemory, harden_process};

use crate::cli::Command;

/// Pins the pages under every secret buffer for the life of the process.
static LOCKED_MEMORY: LockedMemory = LockedMemory::new();

/// Whether `command` handles a secret, and so runs hardened.
///
/// The commands left out hold none, and the hardening would cost them: it takes a moment on
/// Windows, and `autostart` starts the agent, which would inherit the restricted default
/// access list this process sets for itself and then take it for the user's normal list
/// when it starts the dialog and the window.
#[must_use]
pub const fn holds_secrets(command: &Command) -> bool {
    command.row().may_ask_for_a_secret || matches!(command, Command::VaultGenerate { .. })
}

/// Hardens this process if `command` handles a secret, and pins the memory of the secrets
/// it makes from then on. Returns what each measure did; `None` when the command holds no
/// secret and the process was left alone.
///
/// Call it once, as soon as the command line is understood and before anything is typed or
/// read: the measures cannot be undone and only protect what comes after them. Best effort,
/// as everywhere else: a measure that fails leaves the command running without it, and a
/// secret that cannot be pinned is not refused.
///
/// It changes nothing the command needs: the terminal, the pipes and the standard streams
/// work as before, and a command that handles a secret starts no program. One thing is
/// lost on Linux: a process that is not dumpable keeps its `/proc/<pid>/exe` and `cwd` from
/// other processes of the same user, so the agent can no longer read the path and working
/// directory of this one, and its dialog and audit record name the command by its process
/// name alone.
#[must_use]
pub fn harden_for(command: &Command) -> Option<Hardening> {
    if !holds_secrets(command) {
        return None;
    }
    let scope = match command {
        Command::Run { .. } => HardeningScope::Launcher,
        _ => HardeningScope::Leaf,
    };
    let hardening = harden_process(scope);
    chaveiro_core::secret::set_memory_guard(&LOCKED_MEMORY);
    Some(hardening)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::cli;

    fn parsed(arguments: &[&str]) -> Command {
        cli::parse(arguments.iter().map(OsString::from)).unwrap_or_else(|message| {
            panic!("(arguments {arguments:?}): expected a command | received: {message}")
        })
    }

    #[test]
    fn commands_that_handle_a_secret_are_hardened() {
        for arguments in [
            &["vault", "get", "GitHub"][..],
            &["vault", "get", "GitHub", "totp"],
            &["vault", "unlock"],
            &["vault", "login", "ana@example.com"],
            &["vault", "login", "--api-key"],
            &["vault", "list"],
            &["vault", "add", "GitHub", "--password"],
            &["vault", "edit", "GitHub", "--generate"],
            &["vault", "rm", "GitHub"],
            &["vault", "restore", "GitHub"],
            // The agent may ask for the master password in this terminal.
            &["vault", "folder", "list"],
            &["vault", "folder", "rename", "Work", "Office"],
            &["vault", "folder", "move", "Work", "--top-level"],
            &["vault", "folder", "remove", "Work"],
            &["vault", "folder", "restore", "Work"],
            &["vault", "generate"],
            &["browser", "revoke", "Edge"],
            &["ssh", "unlock", "work"],
            &["ssh", "new", "work"],
            &["ssh", "import", "id_ed25519"],
        ] {
            assert!(
                holds_secrets(&parsed(arguments)),
                "({arguments:?}): expected a command that runs hardened | received: left alone"
            );
        }
    }

    #[test]
    fn commands_without_a_secret_are_left_alone() {
        for arguments in [
            &["status"][..],
            &["ssh", "keys"],
            &["ssh", "lock"],
            &["ssh", "setup"],
            &["vault", "status"],
            &["vault", "lock"],
            &["vault", "sync"],
            &["vault", "logout"],
            &["vault", "quick-unlock", "enable"],
            &["gui"],
            &["log"],
            &["reload"],
            &["stop"],
            &["stop", "--force"],
            &["autostart"],
            &["autostart", "enable"],
            &["--help"],
            &["--version"],
        ] {
            assert!(
                !holds_secrets(&parsed(arguments)),
                "({arguments:?}): expected a command that runs as it is | received: hardened"
            );
        }
    }

    #[test]
    fn a_command_without_a_secret_is_not_hardened() {
        // Hardening cannot be undone, so only the answer for a command that holds nothing is
        // checked in this process.
        assert!(harden_for(&parsed(&["status"])).is_none());
    }
}
