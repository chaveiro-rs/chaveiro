// SPDX-License-Identifier: GPL-3.0-or-later

//! The request that the tests of more than one module start from.

use chaveiro_prompt_proto::{
    Action, Ask, KeySource, Origin, PROTOCOL_VERSION, PromptRequest, Subject,
};

/// A yes or no question: `git` data to sign with the key `work`, asked on this computer by
/// no known process and offering nothing optional. A test writes the fields it is about
/// over it.
pub(crate) fn signature_request() -> PromptRequest {
    PromptRequest {
        version: PROTOCOL_VERSION,
        id: "7".into(),
        ask: Ask::Confirm,
        subject: Subject::SshKey {
            name: "work".into(),
            fingerprint: "SHA256:abc".into(),
            algorithm: "ED25519".into(),
            source: KeySource::File,
        },
        action: Action::SshSignature { namespace: "git".into() },
        origin: Origin::Local,
        process: None,
        retention: None,
        burst_seconds: None,
        code_source: None,
        quick_unlock: None,
        quick_unlock_notice: None,
        vault: None,
        unapproved_source: None,
        pin_tries_left: None,
        pin_device_may_lack_key: false,
        timeout_ms: 60_000,
        sign_session: None,
    }
}
