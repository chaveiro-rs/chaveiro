// SPDX-License-Identifier: GPL-3.0-or-later

//! The machine settings the agent's protections depend on.
//!
//! Some protections hold only when the machine is set a certain way: what the agent keeps
//! on disk is safe from a stolen laptop only on an encrypted disk, a secret kept out of
//! swap is only as safe as the hibernation file, and keeping the user's other programs from
//! attaching rests on Yama on Linux and on System Integrity Protection on macOS. Each
//! setting is read here without elevation and without starting a program; one that cannot
//! be read is [`SettingState::Unknown`]. They are notes for `chaveiro status` and
//! `chaveiro-agent --check`, never failures.
//!
//! Each reading is interpreted from what a small reader returns (files of `/proc` and
//! `/sys`, a shell property, the power capabilities, a system call), so that each can be
//! tested with a fake of its reader on any system.

use std::fmt;
use std::path::Path;

use chaveiro_core::explanation::Explanation;

pub mod linux;
pub mod macos;
pub mod windows;

/// A setting a protection depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineSetting {
    /// Encryption of the volume that holds the state and cache directories: BitLocker,
    /// FileVault or dm-crypt. On is what protects them.
    DiskEncryption,
    /// Linux: every swap area encrypted or in memory (zram). On is what protects a secret
    /// swapped out before it was pinned, and a hibernation image.
    SwapEncryption,
    /// Windows: hibernation, which writes memory to `hiberfil.sys`. On is the exposure.
    Hibernation,
    /// Linux: Yama's `kernel.yama.ptrace_scope` above 0. On is what keeps the user's
    /// programs from attaching to a helper before it hardens itself.
    PtraceRestriction,
    /// Linux: kernel lockdown in its `confidentiality` mode. On is what keeps root from
    /// reading the kernel's memory, where the AF_ALG sealing keys lie.
    KernelLockdown,
    /// macOS: System Integrity Protection. On is what keeps a debugger away from the agent.
    IntegrityProtection,
}

impl MachineSetting {
    /// The name the status gives it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DiskEncryption => "disk-encryption",
            Self::SwapEncryption => "swap-encryption",
            Self::Hibernation => "hibernation",
            Self::PtraceRestriction => "ptrace-restriction",
            Self::KernelLockdown => "kernel-lockdown",
            Self::IntegrityProtection => "integrity-protection",
        }
    }

    /// Whether `state` leaves the protection that depends on the setting without it.
    #[must_use]
    pub const fn exposes(self, state: SettingState) -> bool {
        match (self, state) {
            (Self::Hibernation, SettingState::On) => true,
            (Self::Hibernation, _) | (_, SettingState::On | SettingState::Unknown) => false,
            (_, SettingState::Off) => true,
        }
    }
}

impl fmt::Display for MachineSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Whether a setting is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingState {
    /// On.
    On,
    /// Off.
    Off,
    /// It could not be read.
    Unknown,
}

impl SettingState {
    /// `on`, `off` or `unknown`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Unknown => "unknown",
        }
    }
}

/// What was read of one setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingReading {
    /// The setting.
    pub setting: MachineSetting,
    /// Its state.
    pub state: SettingState,
    /// What was read, such as `BitLocker on C:\` or `ptrace_scope 0`, or why nothing could
    /// be.
    pub detail: String,
    /// [`detail`](Self::detail) as a reason a client words in its own language.
    pub explanation: Explanation,
}

impl SettingReading {
    fn new(setting: MachineSetting, state: SettingState, why: Explanation) -> Self {
        Self { setting, state, detail: why.english(), explanation: why }
    }

    /// Whether the state leaves a protection without the setting it depends on.
    #[must_use]
    pub const fn exposes(&self) -> bool {
        self.setting.exposes(self.state)
    }
}

/// `directory`, or the nearest of its parents that exists: a directory the agent has not
/// made yet, such as the cache before a vault is set up, will be made on that volume.
/// `directory` itself when none exists, so that reading it says why.
#[must_use]
pub fn nearest_existing_directory(directory: &Path) -> &Path {
    directory.ancestors().find(|ancestor| ancestor.exists()).unwrap_or(directory)
}

/// The weakest of `readings`, one per directory, as the reading of the whole: off beats
/// unknown, which beats on, since one directory left exposed exposes what it holds. The
/// details of the readings in that state are kept, each once.
#[must_use]
pub fn weakest_reading(
    setting: MachineSetting,
    readings: impl IntoIterator<Item = SettingReading>,
) -> SettingReading {
    let strength = |state: SettingState| match state {
        SettingState::Off => 0,
        SettingState::Unknown => 1,
        SettingState::On => 2,
    };
    let readings: Vec<SettingReading> = readings.into_iter().collect();
    let Some(state) =
        readings.iter().map(|reading| reading.state).min_by_key(|state| strength(*state))
    else {
        return SettingReading::new(setting, SettingState::Unknown, Explanation::NoDirectory);
    };
    let mut reasons: Vec<&Explanation> = Vec::new();
    for reading in readings.iter().filter(|reading| reading.state == state) {
        if !reasons.contains(&&reading.explanation) {
            reasons.push(&reading.explanation);
        }
    }
    let why = reasons
        .into_iter()
        .cloned()
        .reduce(|first, second| Explanation::Both {
            first: Box::new(first),
            second: Box::new(second),
        })
        .unwrap_or(Explanation::NoDirectory);
    SettingReading::new(setting, state, why)
}

/// The settings of this system, read now. The encryption read is that of the volumes
/// holding `stored_dirs`, the state and cache directories, which may be different volumes:
/// the weakest of them stands for all.
#[must_use]
pub fn read_machine_settings(stored_dirs: &[&Path]) -> Vec<SettingReading> {
    #[cfg(target_os = "linux")]
    {
        let files = linux::RealSystemFiles;
        vec![
            weakest_reading(
                MachineSetting::DiskEncryption,
                stored_dirs.iter().map(|directory| {
                    linux::disk_encryption(&files, nearest_existing_directory(directory))
                }),
            ),
            linux::swap_encryption(&files),
            linux::ptrace_restriction(&files),
            linux::kernel_lockdown(&files),
        ]
    }
    #[cfg(windows)]
    {
        let shell = windows::OncePerVolume::new(&windows::ShellBitLockerProperty);
        vec![
            weakest_reading(
                MachineSetting::DiskEncryption,
                stored_dirs.iter().map(|directory| {
                    windows::disk_encryption(&windows::SystemVolumes, &shell, directory)
                }),
            ),
            windows::hibernation(&windows::SystemPowerCapabilities),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        let _ = stored_dirs;
        vec![macos::disk_encryption(), macos::integrity_protection(&macos::SystemCsrConfig)]
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = stored_dirs;
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_exposes_every_setting_but_hibernation_which_exposes_when_on() {
        for setting in [
            MachineSetting::DiskEncryption,
            MachineSetting::SwapEncryption,
            MachineSetting::PtraceRestriction,
            MachineSetting::KernelLockdown,
            MachineSetting::IntegrityProtection,
        ] {
            assert!(setting.exposes(SettingState::Off), "({setting} off)");
            assert!(!setting.exposes(SettingState::On), "({setting} on)");
            assert!(!setting.exposes(SettingState::Unknown), "({setting} unknown)");
        }
        assert!(MachineSetting::Hibernation.exposes(SettingState::On));
        assert!(!MachineSetting::Hibernation.exposes(SettingState::Off));
        assert!(!MachineSetting::Hibernation.exposes(SettingState::Unknown));
    }

    #[test]
    fn the_weakest_directory_stands_for_all() {
        let disk = MachineSetting::DiskEncryption;
        let on_c =
            SettingReading::new(disk, SettingState::On, Explanation::verbatim("BitLocker on C:\\"));
        let off_d = SettingReading::new(
            disk,
            SettingState::Off,
            Explanation::verbatim("BitLocker is off on D:\\"),
        );
        let unknown = SettingReading::new(
            disk,
            SettingState::Unknown,
            Explanation::verbatim("the shell has no value"),
        );
        let cases = [
            (vec![on_c.clone(), on_c.clone()], SettingState::On, "BitLocker on C:\\"),
            (vec![on_c.clone(), unknown.clone()], SettingState::Unknown, "the shell has no value"),
            (vec![on_c.clone(), off_d.clone()], SettingState::Off, "BitLocker is off on D:\\"),
            (vec![unknown.clone(), off_d.clone()], SettingState::Off, "BitLocker is off on D:\\"),
            (vec![off_d.clone(), unknown, on_c], SettingState::Off, "BitLocker is off on D:\\"),
            (vec![], SettingState::Unknown, "no directory to read"),
        ];
        for (readings, state, detail) in cases {
            let states: Vec<SettingState> = readings.iter().map(|reading| reading.state).collect();
            let weakest = weakest_reading(disk, readings);
            assert_eq!(
                (weakest.setting, weakest.state, weakest.detail.as_str()),
                (disk, state, detail),
                "(readings {states:?}): expected {state:?} with {detail:?} | received: {weakest:?}"
            );
        }
        let two_off = weakest_reading(
            disk,
            [
                SettingReading::new(
                    disk,
                    SettingState::Off,
                    Explanation::verbatim("no dm-crypt under 8:2"),
                ),
                SettingReading::new(
                    disk,
                    SettingState::Off,
                    Explanation::verbatim("no dm-crypt under 8:3"),
                ),
            ],
        );
        assert_eq!(two_off.detail, "no dm-crypt under 8:2; no dm-crypt under 8:3");
    }

    #[test]
    fn a_directory_not_made_yet_is_read_through_its_nearest_parent() {
        let temp = std::env::temp_dir();
        let not_made = temp.join("chaveiro-not-made-yet").join("cache");
        assert_eq!(nearest_existing_directory(&not_made), temp.as_path());
        assert_eq!(nearest_existing_directory(&temp), temp.as_path());
        let nowhere = Path::new("relative-and-missing");
        assert_eq!(nearest_existing_directory(nowhere), nowhere, "(no parent exists)");
    }

    #[test]
    fn this_system_reads_its_settings() {
        let temp = std::env::temp_dir();
        let readings =
            read_machine_settings(&[temp.as_path(), temp.join("not-made-yet").as_path()]);
        let expected: &[MachineSetting] = if cfg!(target_os = "linux") {
            &[
                MachineSetting::DiskEncryption,
                MachineSetting::SwapEncryption,
                MachineSetting::PtraceRestriction,
                MachineSetting::KernelLockdown,
            ]
        } else if cfg!(windows) {
            &[MachineSetting::DiskEncryption, MachineSetting::Hibernation]
        } else if cfg!(target_os = "macos") {
            &[MachineSetting::DiskEncryption, MachineSetting::IntegrityProtection]
        } else {
            &[]
        };
        let received: Vec<MachineSetting> =
            readings.iter().map(|reading| reading.setting).collect();
        assert_eq!(received, expected, "(settings of this system): {readings:?}");
    }
}
