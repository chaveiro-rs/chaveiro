// SPDX-License-Identifier: GPL-3.0-or-later

//! Fakes and fixtures that the tests of more than one module share.

use std::collections::VecDeque;
use std::io;

use chaveiro_platform::terminal::TerminalDevice;
use chaveiro_proto::{
    DaemonStatus, Response, SshKey, SshKeyPolicy, SshKeySource, SshKeyState, VaultItem,
    VaultItemType, VaultKind, VaultState, VaultStatus, VaultSupport,
};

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

/// An item with nothing beyond its `id`, `name` and type, for a test to write the fields it
/// is about over. `VaultItem` has no `Default`, so that the agent's own listing fails to
/// build when it misses a field.
pub(crate) fn bare_item(id: &str, name: &str, item_type: VaultItemType) -> VaultItem {
    VaultItem {
        id: id.into(),
        name: name.into(),
        item_type,
        subtitle: None,
        uris: Vec::new(),
        favorite: false,
        folder: None,
        filled_fields: None,
        custom_fields: None,
        edit_refusal: None,
        trash_refusal: None,
        card: None,
        identity: None,
        reprompt: false,
        password_hidden: false,
        attachments: Vec::new(),
    }
}

/// The locked key file `work`, used on this computer alone.
pub(crate) fn sample_key() -> SshKey {
    SshKey {
        name: "work".into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: "ED25519".into(),
        public_key: "ssh-ed25519 AAAA work".into(),
        source: SshKeySource::File,
        state: SshKeyState::Locked,
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "session".into(),
            relock_on: Vec::new(),
            origins: vec!["local".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: None,
        certificate: None,
    }
}

/// An agent with two key files, one of them unlocked, and no vault.
pub(crate) fn sample_status() -> DaemonStatus {
    DaemonStatus {
        version: "0.1.0".into(),
        pid: 4242,
        started: "2026-12-07T09:12:00.000Z".into(),
        uptime_seconds: 11_520,
        config_file: "/home/ana/.config/chaveiro/config.toml".into(),
        agent_endpoint: "/run/user/1000/chaveiro/agent.sock".into(),
        identity_agent: "/run/user/1000/chaveiro/agent.sock".into(),
        wsl_endpoint: None,
        wsl_listeners: Vec::new(),
        prompter: "/usr/bin/chaveiro-prompt".into(),
        prompter_available: true,
        keys: 2,
        unlocked_keys: 1,
        hardening: vec!["not_dumpable".into(), "core_size_zeroed".into()],
        sealing: None,
        helpers_readable: None,
        update_installed: false,
        update_available: None,
        update_install: None,
        window_shortcut: None,
        window_auto_type: false,
        vault: None,
        vaults: Vec::new(),
        credential_store: None,
        configuration: None,
        machine: Vec::new(),
        problems: Vec::new(),
        capabilities: None,
        sign_sessions: Vec::new(),
    }
}

/// The status answer of [`sample_status`]'s agent when it lists `capabilities`; `None` is an
/// agent older than the list.
pub(crate) fn status_with(capabilities: Option<Vec<String>>) -> Response {
    Response::Status(Box::new(DaemonStatus { capabilities, ..sample_status() }))
}
