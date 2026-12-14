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
}

impl SettingReading {
    fn new(setting: MachineSetting, state: SettingState, detail: impl Into<String>) -> Self {
        Self { setting, state, detail: detail.into() }
    }

    /// Whether the state leaves a protection without the setting it depends on.
    #[must_use]
    pub const fn exposes(&self) -> bool {
        self.setting.exposes(self.state)
    }
}

/// The settings of this system, read now. `state_dir` names the volume whose encryption
/// is read.
#[must_use]
pub fn read_machine_settings(state_dir: &Path) -> Vec<SettingReading> {
    #[cfg(target_os = "linux")]
    {
        let files = linux::RealSystemFiles;
        vec![
            linux::disk_encryption(&files, state_dir),
            linux::swap_encryption(&files),
            linux::ptrace_restriction(&files),
        ]
    }
    #[cfg(windows)]
    {
        vec![
            windows::disk_encryption(&windows::ShellBitLockerProperty, state_dir),
            windows::hibernation(&windows::SystemPowerCapabilities),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        let _ = state_dir;
        vec![macos::disk_encryption(), macos::integrity_protection(&macos::SystemCsrConfig)]
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        let _ = state_dir;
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
    fn this_system_reads_its_settings() {
        let readings = read_machine_settings(&std::env::temp_dir());
        let expected: &[MachineSetting] = if cfg!(target_os = "linux") {
            &[
                MachineSetting::DiskEncryption,
                MachineSetting::SwapEncryption,
                MachineSetting::PtraceRestriction,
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
