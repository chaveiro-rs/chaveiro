// SPDX-License-Identifier: MIT OR Apache-2.0

//! Sample requests the tests of several modules share.

use crate::PROTOCOL_VERSION;
use crate::action::{Action, KeySource, Subject};
use crate::request::{Ask, Origin, Process, PromptRequest, RetentionChoices};

pub(super) fn login_request() -> PromptRequest {
    PromptRequest {
        version: PROTOCOL_VERSION,
        id: "42".into(),
        ask: Ask::Passphrase,
        subject: Subject::SshKey {
            name: "infra".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            source: KeySource::File,
        },
        action: Action::SshLogin {
            user: "root".into(),
            host: Some("web1.example.com".into()),
            host_key_fingerprint: Some("SHA256:host".into()),
            certificate: None,
        },
        origin: Origin::Forwarded {
            host: None,
            host_key_fingerprint: "SHA256:hop".into(),
            through: Vec::new(),
        },
        process: Some(Process {
            pid: 7,
            name: "ssh".into(),
            executable: Some("/usr/bin/ssh".into()),
            ancestors: vec!["git".into(), "bash".into()],
            working_directory: None,
        }),
        retention: Some(RetentionChoices {
            choices: vec!["never".into(), "8h".into()],
            default: "8h".into(),
        }),
        burst_seconds: Some(30),
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: None,
        pin_tries_left: None,
        pin_device_may_lack_key: false,
        timeout_ms: 90_000,
        sign_session: None,
    }
}
