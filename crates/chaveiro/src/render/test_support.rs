// SPDX-License-Identifier: GPL-3.0-or-later

//! The fixtures that the tests of more than one part of the text share.

use chaveiro_i18n::{Language, with_language};
use chaveiro_platform::local_time::UtcOffsets;
use chaveiro_proto::{
    AuditAction, AuditEvent, AuditOutcome, AuditProcess, AuditRecord, KeepassSettings, SshKey,
    SshKeyPolicy, SshKeySource, SshKeyState,
};

pub(super) fn key(name: &str, algorithm: &str, state: SshKeyState, origins: &[&str]) -> SshKey {
    SshKey {
        name: name.into(),
        fingerprint: "SHA256:abc".into(),
        algorithm: algorithm.into(),
        public_key: format!("ssh-ed25519 AAAA {name}"),
        source: SshKeySource::File,
        state,
        passphrase: Some(true),
        policy: SshKeyPolicy {
            gate: "confirm".into(),
            retain: "8h".into(),
            max_retain: "session".into(),
            relock_on: Vec::new(),
            origins: origins.iter().map(|origin| (*origin).to_owned()).collect(),
            gui_only: false,
            burst: true,
            sign_session: "off".to_owned(),
        },
        policy_edit: None,
        certificate: None,
    }
}

pub(super) fn records() -> Vec<AuditRecord> {
    vec![
        AuditRecord {
            time: "2026-12-07T17:36:40.123Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                purpose: Some("login tester".into()),
                host: Some("[localhost]:2222".into()),
                origin: Some("local".into()),
                approval: Some("passphrase".into()),
                process: Some(AuditProcess {
                    pid: 46_208,
                    name: "ssh".into(),
                    executable: None,
                    ancestors: Vec::new(),
                }),
                ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Allowed)
            },
        },
        AuditRecord {
            time: "2026-12-07T17:36:41.000Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                purpose: Some("signature git".into()),
                origin: Some("forwarded:[localhost]:2223".into()),
                reason: Some("origin-not-allowed".into()),
                ..AuditEvent::new(AuditAction::Sign, AuditOutcome::Refused)
            },
        },
        AuditRecord {
            time: "2026-12-07T18:00:00.000Z".into(),
            event: AuditEvent {
                reason: Some("screen-lock".into()),
                ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
            },
        },
        AuditRecord {
            time: "2026-12-07T18:05:00.000Z".into(),
            event: AuditEvent {
                subject: Some("work".into()),
                subject_id: Some("SHA256:abc".into()),
                origin: Some("local".into()),
                reason: Some("user".into()),
                process: Some(AuditProcess {
                    pid: 5_120,
                    name: "chaveiro".into(),
                    executable: None,
                    ancestors: Vec::new(),
                }),
                ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
            },
        },
        AuditRecord {
            time: "2026-12-07T18:10:00.000Z".into(),
            event: AuditEvent {
                reason: Some("expired".into()),
                ..AuditEvent::new(AuditAction::Lock, AuditOutcome::Allowed)
            },
        },
    ]
}

/// A zone 3 hours behind UTC that moves to 2 hours behind at 18:00 UTC on 2026-12-07,
/// in the middle of [`records`].
pub(super) struct SummerTimeAtSix;

impl UtcOffsets for SummerTimeAtSix {
    fn utc_offset_at(&self, unix_seconds: u64) -> Option<i32> {
        const SIX_PM_UTC: u64 = 1_796_666_400; // 2026-12-07T18:00:00Z
        Some(if unix_seconds < SIX_PM_UTC { -3 * 3600 } else { -2 * 3600 })
    }
}

/// A system that cannot say what its offset is.
pub(super) struct UnknownOffsets;

impl UtcOffsets for UnknownOffsets {
    fn utc_offset_at(&self, _unix_seconds: u64) -> Option<i32> {
        None
    }
}

pub(super) fn rendered_in(language: Language, output: impl FnOnce() -> String) -> String {
    with_language(language, output)
}

/// Asserts that `output` differs between the languages that have a catalog, and that each
/// text still carries every `fill`: the user's data the sentence is built around.
pub(super) fn assert_translated_around(what: &str, fill: &[&str], output: impl Fn() -> String) {
    let english = rendered_in(Language::English, &output);
    for language in Language::ALL {
        let text = rendered_in(language, &output);
        for value in fill {
            assert!(
                text.contains(value),
                "({what}, {tag}): expected {value:?} in the text | received:\n{text}",
                tag = language.tag()
            );
        }
        assert!(
            !text.contains('{') || english.contains('{'),
            "({what}, {tag}): expected every placeholder filled | received:\n{text}",
            tag = language.tag()
        );
        if language != Language::English {
            assert_ne!(
                text,
                english,
                "({what}, {tag}): expected words that differ from English | received the same",
                tag = language.tag()
            );
        }
    }
}

pub(super) fn sample_keepass_settings() -> KeepassSettings {
    KeepassSettings {
        path: "/home/ana/vault.kdbx".into(),
        format: "KDBX 4.0".into(),
        name: "Home".into(),
        description: String::new(),
        cipher: "aes256".into(),
        compression: "gzip".into(),
        key_derivation: "Argon2id, 64 MiB, 10 passes, 2 lanes".into(),
        kdf: "argon2id".into(),
        kdf_memory_kib: Some(64 * 1024),
        kdf_iterations: Some(10),
        kdf_parallelism: Some(2),
        kdf_rounds: None,
        recycle_bin: true,
        recycle_bin_group: Some("Recycle Bin".into()),
        history_max_items: 10,
        history_max_size: 6 * 1024 * 1024,
    }
}
