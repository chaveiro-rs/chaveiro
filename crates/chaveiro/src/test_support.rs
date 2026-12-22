// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes and fixtures that the tests of more than one module share.

use std::collections::VecDeque;
use std::io;

use chaveiro_platform::terminal::TerminalDevice;
use chaveiro_proto::{VaultKind, VaultState, VaultStatus, VaultSupport};

/// A terminal that types `typed` and records what it showed and whether each read was
/// hidden.
#[derive(Default)]
pub(crate) struct ScriptedTerminal {
    pub(crate) typed: VecDeque<u8>,
    pub(crate) shown: String,
    pub(crate) hidden: bool,
    pub(crate) read_while_hidden: Vec<bool>,
}

impl ScriptedTerminal {
    pub(crate) fn typing(text: &str) -> Self {
        Self { typed: text.bytes().collect(), ..Self::default() }
    }
}

impl TerminalDevice for ScriptedTerminal {
    fn write_text(&mut self, text: &str) -> io::Result<()> {
        self.shown.push_str(text);
        Ok(())
    }

    fn hide_input(&mut self) -> io::Result<()> {
        self.hidden = true;
        Ok(())
    }

    fn restore_input(&mut self) -> io::Result<()> {
        self.hidden = false;
        Ok(())
    }

    fn read_input(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.read_while_hidden.push(self.hidden);
        let Some(byte) = self.typed.pop_front() else { return Ok(0) };
        let Some(slot) = buffer.first_mut() else { return Ok(0) };
        *slot = byte;
        Ok(1)
    }
}

/// A Bitwarden vault in `state`, with two SSH keys.
pub(crate) fn sample_vault(state: VaultState) -> VaultStatus {
    VaultStatus {
        server: "https://vault.example.com".into(),
        kind: VaultKind::Bitwarden,
        supports: VaultSupport::default(),
        state,
        account: (state != VaultState::LoggedOut).then(|| "ana@example.com".into()),
        login_required: false,
        reason: None,
        ssh_keys: 2,
        synced_seconds_ago: None,
        sync_problem: None,
        configured_email: None,
        cli_gate: None,
        clipboard_clear_seconds: None,
        login_method: None,
        warnings: Vec::new(),
        keyring_problem: None,
        trash_deletes_for_good: false,
    }
}

/// A KeePass database in `state`, which the agent only reads.
pub(crate) fn sample_database(state: VaultState) -> VaultStatus {
    VaultStatus {
        server: "~/work.kdbx".into(),
        kind: VaultKind::Keepass,
        supports: VaultSupport { login: false, sync: false, write: false, quick_unlock: false },
        account: (state != VaultState::LoggedOut).then(|| "work.kdbx".into()),
        reason: (state == VaultState::LoggedOut).then(|| "the file does not exist".into()),
        ..sample_vault(state)
    }
}
