// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine settings the agent's protections depend on, as the notes of `chaveiro
//! status` and `chaveiro-agent --check`. None of them is a problem or fails the check: the
//! agent runs the same either way, and the user decides what to change.
//!
//! Hibernation is noted only while something does not lock on `suspend`: what locks then is
//! out of memory before the hibernation file is written. The credential store is noted when
//! it is the files of the state directory, whose entries are not encrypted.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use chaveiro_core::policy::RelockEvent;
use chaveiro_platform::machine_settings::{MachineSetting, SettingReading, SettingState};
use chaveiro_prompt_proto::KeySource;
use chaveiro_proto::MachineNote;

/// What the notes take besides the settings read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NoteContext {
    /// Whether the vault, when there is one, and every key served lock on `suspend`.
    pub everything_locks_on_suspend: bool,
    /// Where the credential store keeps its entries when it is the files of the state
    /// directory, as the status describes it; `None` for a system store or no vault.
    pub credential_files: Option<String>,
}

/// The note `setting` of `chaveiro status` gives the credential store kept in files.
pub const CREDENTIAL_STORE_SETTING: &str = "credential-store";

/// Whether a suspend locks everything that holds a secret: the vault, when there is one
/// (`vault_locks_on_suspend`), and each key of `keys` that is not the vault's, whose own
/// `relock_on` has to name it. A key of the vault goes when the vault locks.
#[must_use]
pub fn everything_locks_on_suspend<'a>(
    vault_locks_on_suspend: Option<bool>,
    keys: impl IntoIterator<Item = (KeySource, &'a BTreeSet<RelockEvent>)>,
) -> bool {
    vault_locks_on_suspend.unwrap_or(true)
        && keys.into_iter().all(|(source, relock_on)| {
            source == KeySource::Vault || relock_on.contains(&RelockEvent::Suspend)
        })
}

/// The notes for `readings` in `context`.
#[must_use]
pub fn machine_notes(readings: &[SettingReading], context: &NoteContext) -> Vec<MachineNote> {
    let mut notes: Vec<MachineNote> = readings
        .iter()
        .filter(|reading| {
            reading.setting != MachineSetting::Hibernation || !context.everything_locks_on_suspend
        })
        .map(|reading| MachineNote {
            setting: reading.setting.name().to_owned(),
            state: reading.state.as_str().to_owned(),
            exposes: reading.exposes(),
            detail: reading.detail.clone(),
        })
        .collect();
    if let Some(files) = &context.credential_files {
        notes.push(MachineNote {
            setting: CREDENTIAL_STORE_SETTING.to_owned(),
            state: SettingState::Off.as_str().to_owned(),
            exposes: true,
            detail: format!("{files}: its entries are not encrypted"),
        });
    }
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
        SettingReading { setting, state, detail: format!("{setting} {}", state.as_str()) }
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
            settings(&NoteContext { everything_locks_on_suspend: false, credential_files: None }),
            ["disk-encryption", "hibernation"]
        );
        assert_eq!(
            settings(&NoteContext { everything_locks_on_suspend: true, credential_files: None }),
            ["disk-encryption"]
        );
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
