// SPDX-License-Identifier: GPL-3.0-or-later

//! Samples and fixtures that the tests of more than one module share.

use std::path::Path;

use chaveiro_proto::{Request, SshKey, SshKeyPolicy, SshKeyPolicyEdit, SshKeySource, SshKeyState};

use crate::daemon::{Daemon, DaemonError};
use crate::fixture::{FixtureDaemon, Scenario};

/// The `keepass` fixture, its dialogs answering at once, changed by `adjust`.
pub(crate) fn keepass_daemon(adjust: impl FnOnce(&mut Scenario)) -> FixtureDaemon {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("fixtures").join("keepass");
    FixtureDaemon::with_scenario(&directory, |scenario| {
        scenario.dialog_ms = 0;
        adjust(scenario);
    })
    .unwrap_or_else(|message| {
        panic!("(fixture keepass): expected it to open | received: {message}")
    })
}

/// The reason of the refusal `request` gets from `daemon`.
pub(crate) fn refused_with(daemon: &FixtureDaemon, request: &Request) -> String {
    match daemon.call(request) {
        Err(DaemonError::Refused(error)) => error.reason.unwrap_or_default(),
        other => panic!("({}): expected a refusal | received: {other:?}", request.name()),
    }
}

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
