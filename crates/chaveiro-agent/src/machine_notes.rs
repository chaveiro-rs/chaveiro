// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine settings the agent's protections depend on, as the notes of `chaveiro
//! status` and `chaveiro-agent --check`. None of them is a problem or fails the check: the
//! agent runs the same either way, and the user decides what to change.
//!
//! Hibernation is noted only while something does not lock on `suspend`: what locks then is
//! out of memory before the hibernation file is written. The credential store is noted when
//! it is the files of the state directory, whose entries are not encrypted. On Linux,
//! whether a suspend waits for that lock (logind's delay inhibitor) is noted while
//! something locks on `suspend`. The kernel lockdown mode is noted on Linux while the
//! sealer in use is AF_ALG, whose keys lie in kernel memory.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use chaveiro_core::explanation::Explanation;
use chaveiro_core::policy::RelockEvent;
use chaveiro_platform::machine_settings::{MachineSetting, SettingReading, SettingState};
use chaveiro_prompt_proto::KeySource;
use chaveiro_proto::MachineNote;
use chaveiro_session::SuspendWait;

/// What the notes take besides the settings read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoteContext {
    /// Whether the vault, when there is one, and every key served lock on `suspend`.
    pub everything_locks_on_suspend: bool,
    /// Where the credential store keeps its entries when it is the files of the state
    /// directory, as the status describes it; `None` for a system store or no vault.
    pub credential_files: Option<String>,
    /// Whether a suspend waits for the lock, given only while something locks on
    /// `suspend`; `None` leaves the note out. [`SuspendWait::Notification`] is not noted:
    /// macOS and Windows wait by their own means.
    pub suspend_wait: Option<SuspendWait>,
    /// Whether the sealer in use keeps the session keys in the Linux kernel (AF_ALG): the
    /// kernel lockdown mode matters only then, so its note is left out otherwise.
    pub sealed_in_kernel: bool,
}

/// The name [`chaveiro_core::seal::MemorySealer::backend`] gives the Linux kernel's crypto
/// API.
pub const AF_ALG_BACKEND: &str = "AF_ALG";

/// The note `setting` of `chaveiro status` gives the credential store kept in files.
pub const CREDENTIAL_STORE_SETTING: &str = "credential-store";

/// The note `setting` of `chaveiro status` that says whether a suspend waits for the lock.
pub const SUSPEND_WAIT_SETTING: &str = "suspend-wait";

/// Whether a suspend locks anything: the vault (`vault_locks_on_suspend`), or a key of
/// `keys` that is a key file and whose own `relock_on` names it. A security key holds
/// nothing in memory, so it has nothing to lock.
#[must_use]
pub fn something_locks_on_suspend<'a>(
    vault_locks_on_suspend: Option<bool>,
    keys: impl IntoIterator<Item = (KeySource, &'a BTreeSet<RelockEvent>)>,
) -> bool {
    vault_locks_on_suspend == Some(true)
        || keys.into_iter().any(|(source, relock_on)| {
            source == KeySource::File && relock_on.contains(&RelockEvent::Suspend)
        })
}

/// A note whose words are `why`.
fn note(setting: &str, state: SettingState, exposes: bool, why: Explanation) -> MachineNote {
    MachineNote {
        setting: setting.to_owned(),
        state: state.as_str().to_owned(),
        exposes,
        detail: why.english(),
        explanation: Some(why),
    }
}

/// Why the lock may race the suspend: the session monitor's own reasons have words in
/// every language, and a diagnostic is shown as it is.
fn racing_reason(reason: &str) -> Explanation {
    [
        Explanation::NoSystemBus,
        Explanation::SystemBusLost,
        Explanation::NoLogind,
        Explanation::InhibitorReleased,
        Explanation::MonitorStopped,
        Explanation::MonitorNotStarted,
    ]
    .into_iter()
    .find(|known| known.english() == reason)
    .unwrap_or_else(|| Explanation::verbatim(reason))
}

/// The note for `wait`, when it is one to note.
fn suspend_wait_note(wait: &SuspendWait) -> Option<MachineNote> {
    let (state, exposes, why) = match wait {
        SuspendWait::Notification => return None,
        SuspendWait::Inhibitor => (SettingState::On, false, Explanation::LogindWaits),
        SuspendWait::Racing(reason) => (
            SettingState::Off,
            true,
            Explanation::SuspendRaces { reason: Box::new(racing_reason(reason)) },
        ),
    };
    Some(note(SUSPEND_WAIT_SETTING, state, exposes, why))
}

/// Whether a suspend locks everything that holds a secret: the vault, when there is one
/// (`vault_locks_on_suspend`), and each key file of `keys`, whose own `relock_on` has to
/// name it. A key of the vault goes when the vault locks; a security key holds no secret.
#[must_use]
pub fn everything_locks_on_suspend<'a>(
    vault_locks_on_suspend: Option<bool>,
    keys: impl IntoIterator<Item = (KeySource, &'a BTreeSet<RelockEvent>)>,
) -> bool {
    vault_locks_on_suspend.unwrap_or(true)
        && keys.into_iter().all(|(source, relock_on)| {
            source != KeySource::File || relock_on.contains(&RelockEvent::Suspend)
        })
}

/// The notes for `readings` in `context`.
#[must_use]
pub fn machine_notes(readings: &[SettingReading], context: &NoteContext) -> Vec<MachineNote> {
    let mut notes: Vec<MachineNote> = readings
        .iter()
        .filter(|reading| match reading.setting {
            MachineSetting::Hibernation => !context.everything_locks_on_suspend,
            MachineSetting::KernelLockdown => context.sealed_in_kernel,
            _ => true,
        })
        .map(|reading| MachineNote {
            setting: reading.setting.name().to_owned(),
            state: reading.state.as_str().to_owned(),
            exposes: reading.exposes(),
            detail: reading.detail.clone(),
            explanation: Some(reading.explanation.clone()),
        })
        .collect();
    if let Some(files) = &context.credential_files {
        notes.push(note(
            CREDENTIAL_STORE_SETTING,
            SettingState::Off,
            true,
            Explanation::CredentialFilesUnencrypted { store: files.clone() },
        ));
    }
    notes.extend(context.suspend_wait.as_ref().and_then(suspend_wait_note));
    notes
}

/// The `Machine:` block of `--check`, empty for no notes.
#[must_use]
pub fn machine_lines(notes: &[MachineNote]) -> String {
    if notes.is_empty() {
        return String::new();
    }
    let mut lines = "Machine (notes, not part of the check):\n".to_owned();
    for note in notes {
        let _ = writeln!(lines, "  {}  {}: {}", note.setting, note.state, note.detail);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(setting: MachineSetting, state: SettingState) -> SettingReading {
        let detail = format!("{setting} {}", state.as_str());
        let explanation = Explanation::verbatim(&*detail);
        SettingReading { setting, state, detail, explanation }
    }

    #[test]
    fn every_reason_the_session_monitor_gives_has_a_code() {
        let source = include_str!("../../chaveiro-session/src/linux.rs");
        let reasons: Vec<&str> = source
            .lines()
            .filter(|line| line.starts_with("const ") && line.contains(": &str = "))
            .filter_map(|line| line.split('"').nth(1))
            // The reasons are written to follow a colon; what logind is told starts a sentence.
            .filter(|text| text.starts_with(char::is_lowercase) && text.contains(' '))
            .collect();
        assert_eq!(reasons.len(), 5, "(session reasons): expected 5 | received: {reasons:?}");
        for reason in reasons {
            assert!(
                !matches!(racing_reason(reason), Explanation::Verbatim { .. }),
                "({reason}): expected a reason code | received: the text as it is"
            );
        }
    }

    #[test]
    fn hibernation_is_noted_only_while_something_does_not_lock_on_suspend() {
        let readings = [
            reading(MachineSetting::DiskEncryption, SettingState::Off),
            reading(MachineSetting::Hibernation, SettingState::On),
        ];
        let settings = |context: &NoteContext| -> Vec<String> {
            machine_notes(&readings, context).into_iter().map(|note| note.setting).collect()
        };
        assert_eq!(
            settings(&NoteContext { everything_locks_on_suspend: false, ..NoteContext::default() }),
            ["disk-encryption", "hibernation"]
        );
        assert_eq!(
            settings(&NoteContext { everything_locks_on_suspend: true, ..NoteContext::default() }),
            ["disk-encryption"]
        );
    }

    /// #222: the status says whether a suspend waits for the lock on Linux, and why the
    /// lock may race the suspend when it does not.
    #[test]
    fn whether_a_suspend_waits_for_the_lock_is_noted_from_logind_only() {
        let notes_for = |wait: Option<SuspendWait>| -> Vec<(String, String, bool, String)> {
            machine_notes(&[], &NoteContext { suspend_wait: wait, ..NoteContext::default() })
                .into_iter()
                .map(|note| (note.setting, note.state, note.exposes, note.detail))
                .collect()
        };
        assert_eq!(
            notes_for(Some(SuspendWait::Racing("logind is not running".to_owned()))),
            [(
                SUSPEND_WAIT_SETTING.to_owned(),
                "off".to_owned(),
                true,
                "logind is not running: the lock may race the suspend".to_owned()
            )]
        );
        assert_eq!(
            notes_for(Some(SuspendWait::Inhibitor)),
            [(
                SUSPEND_WAIT_SETTING.to_owned(),
                "on".to_owned(),
                false,
                "logind waits for the lock before it sleeps, up to its InhibitDelayMaxSec"
                    .to_owned()
            )]
        );
        assert_eq!(notes_for(Some(SuspendWait::Notification)), [], "(macOS, Windows)");
        assert_eq!(notes_for(None), [], "(nothing locks on suspend)");
    }

    /// #297: lockdown matters only while the session keys sit in the kernel.
    #[test]
    fn kernel_lockdown_is_noted_only_while_the_sealer_is_in_the_kernel() {
        let readings = [
            reading(MachineSetting::PtraceRestriction, SettingState::On),
            reading(MachineSetting::KernelLockdown, SettingState::Off),
        ];
        let settings = |sealed_in_kernel: bool| -> Vec<String> {
            machine_notes(&readings, &NoteContext { sealed_in_kernel, ..NoteContext::default() })
                .into_iter()
                .map(|note| note.setting)
                .collect()
        };
        assert_eq!(settings(true), ["ptrace-restriction", "kernel-lockdown"]);
        assert_eq!(settings(false), ["ptrace-restriction"], "(sealer not AF_ALG)");
        let notes =
            machine_notes(&readings, &NoteContext { sealed_in_kernel: true, ..Default::default() });
        assert_eq!(
            (notes[1].state.as_str(), notes[1].exposes),
            ("off", true),
            "(lockdown off under AF_ALG): expected a note that exposes | received: {notes:?}"
        );
    }

    #[test]
    fn a_suspend_locks_something_when_the_vault_or_a_file_key_says_so() {
        let suspend = BTreeSet::from([RelockEvent::Suspend]);
        let screen_lock = BTreeSet::from([RelockEvent::ScreenLock]);
        let cases = [
            ("no vault, no key", None, vec![], false),
            ("a vault that locks", Some(true), vec![], true),
            ("a vault that stays open", Some(false), vec![], false),
            ("a file key that locks", None, vec![(KeySource::File, &suspend)], true),
            ("a file key that stays", Some(false), vec![(KeySource::File, &screen_lock)], false),
            // The vault's keys go with the vault, which says for them.
            ("a vault key", Some(false), vec![(KeySource::Vault, &suspend)], false),
            // A device holds the key, so a suspend has nothing of it to lock.
            ("a security key", None, vec![(KeySource::SecurityKey, &suspend)], false),
            ("a TPM key", None, vec![(KeySource::Tpm, &suspend)], false),
            ("a Secure Enclave key", None, vec![(KeySource::SecureEnclave, &suspend)], false),
        ];
        for (case, vault, keys, expected) in cases {
            assert_eq!(
                something_locks_on_suspend(vault, keys),
                expected,
                "({case}): expected {expected}"
            );
        }
    }

    #[test]
    fn a_suspend_locks_everything_only_when_the_vault_and_each_file_key_say_so() {
        let suspend = BTreeSet::from([RelockEvent::Suspend, RelockEvent::ScreenLock]);
        let screen_lock = BTreeSet::from([RelockEvent::ScreenLock]);
        let cases = [
            ("no vault, no key", None, vec![], true),
            ("a vault that locks", Some(true), vec![], true),
            ("a vault that stays open", Some(false), vec![], false),
            ("a file key that locks", None, vec![(KeySource::File, &suspend)], true),
            ("a file key that stays", None, vec![(KeySource::File, &screen_lock)], false),
            // The vault's key goes with the vault.
            (
                "a vault key without suspend",
                Some(true),
                vec![(KeySource::Vault, &screen_lock)],
                true,
            ),
            // A security key keeps no secret in memory, whatever its relock settings.
            ("a security key", None, vec![(KeySource::SecurityKey, &screen_lock)], true),
            ("a TPM key", None, vec![(KeySource::Tpm, &screen_lock)], true),
            ("a Secure Enclave key", None, vec![(KeySource::SecureEnclave, &screen_lock)], true),
        ];
        for (case, vault, keys, expected) in cases {
            assert_eq!(
                everything_locks_on_suspend(vault, keys),
                expected,
                "({case}): expected {expected}"
            );
        }
    }

    #[test]
    fn a_note_says_its_state_and_whether_it_exposes_a_protection() {
        let notes = machine_notes(
            &[
                reading(MachineSetting::DiskEncryption, SettingState::On),
                reading(MachineSetting::PtraceRestriction, SettingState::Off),
                reading(MachineSetting::SwapEncryption, SettingState::Unknown),
            ],
            &NoteContext::default(),
        );
        let shown: Vec<(&str, &str, bool)> = notes
            .iter()
            .map(|note| (note.setting.as_str(), note.state.as_str(), note.exposes))
            .collect();
        assert_eq!(
            shown,
            [
                ("disk-encryption", "on", false),
                ("ptrace-restriction", "off", true),
                ("swap-encryption", "unknown", false),
            ]
        );
    }

    #[test]
    fn the_credential_files_are_noted_and_a_system_store_is_not() {
        let files = NoteContext {
            everything_locks_on_suspend: true,
            credential_files: Some("files in /home/ana/.local/state/chaveiro/credentials".into()),
            suspend_wait: None,
            sealed_in_kernel: false,
        };
        let notes = machine_notes(&[], &files);
        assert_eq!(notes.len(), 1, "(file store): expected one note | received: {notes:?}");
        assert_eq!((notes[0].setting.as_str(), notes[0].exposes), (CREDENTIAL_STORE_SETTING, true));
        assert!(notes[0].detail.ends_with("its entries are not encrypted"), "{notes:?}");
        assert_eq!(machine_notes(&[], &NoteContext::default()), []);
    }

    #[test]
    fn the_check_lists_the_notes_after_a_heading_and_nothing_without_them() {
        assert_eq!(machine_lines(&[]), "");
        let notes = machine_notes(
            &[reading(MachineSetting::Hibernation, SettingState::On)],
            &NoteContext::default(),
        );
        assert_eq!(
            machine_lines(&notes),
            "Machine (notes, not part of the check):\n  hibernation  on: hibernation on\n"
        );
    }
}
