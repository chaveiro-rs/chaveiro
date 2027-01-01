// SPDX-License-Identifier: GPL-3.0-or-later

//! Samples that the tests of more than one module share.

use chaveiro_proto::{SshKey, SshKeyPolicy, SshKeyPolicyEdit, SshKeySource, SshKeyState};

/// The locked key file `work`, used on this computer alone, whose policy can be edited.
pub(crate) fn file_key() -> SshKey {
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
            max_retain: "8h".into(),
            relock_on: vec!["screen-lock".into()],
            origins: vec!["local".into()],
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: Some(SshKeyPolicyEdit::default()),
        certificate: None,
    }
}
