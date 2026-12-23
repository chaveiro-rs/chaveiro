// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS: System Integrity Protection, from `csr_get_active_config`, the system call
//! `csrutil status` makes. FileVault is not read: the only reader that needs no elevation
//! is `fdesetup status`, a program, and the agent does not start programs to fill in its
//! status.

use super::{MachineSetting, SettingReading, SettingState};
use chaveiro_core::explanation::Explanation;

/// SIP allowances that open the agent to another program of the user: a debugger
/// (`CSR_ALLOW_TASK_FOR_PID`, `CSR_ALLOW_KERNEL_DEBUGGER`, `CSR_ALLOW_UNRESTRICTED_DTRACE`)
/// or writing the system's files (`CSR_ALLOW_UNRESTRICTED_FS`).
const LOOSENING_ALLOWANCES: [(u32, &str); 4] = [
    (0x2, "unrestricted file system"),
    (0x4, "task_for_pid"),
    (0x8, "kernel debugger"),
    (0x20, "unrestricted dtrace"),
];

/// Reads the active SIP configuration.
pub trait CsrConfig {
    /// The allowances in effect, as `csr_get_active_config` gives them: 0 is SIP fully on.
    ///
    /// # Errors
    /// The call failed.
    fn active_config(&self) -> Result<u32, String>;
}

/// FileVault, which is not read: see the module documentation.
#[must_use]
pub fn disk_encryption() -> SettingReading {
    SettingReading::new(
        MachineSetting::DiskEncryption,
        SettingState::Unknown,
        Explanation::FileVaultNotRead,
    )
}

/// System Integrity Protection: off when it allows a debugger to attach (`task_for_pid`,
/// the kernel debugger, unrestricted DTrace) or the system's files to be written.
#[must_use]
pub fn integrity_protection(source: &dyn CsrConfig) -> SettingReading {
    let setting = MachineSetting::IntegrityProtection;
    match source.active_config() {
        Ok(config) => {
            let allowed: Vec<&str> = LOOSENING_ALLOWANCES
                .iter()
                .filter(|(flag, _)| config & flag != 0)
                .map(|(_, name)| *name)
                .collect();
            if allowed.is_empty() {
                SettingReading::new(
                    setting,
                    SettingState::On,
                    Explanation::verbatim(format!("configuration {config:#x}")),
                )
            } else {
                SettingReading::new(
                    setting,
                    SettingState::Off,
                    Explanation::IntegrityProtectionAllows { allowed: allowed.join(", ") },
                )
            }
        }
        Err(error) => {
            SettingReading::new(setting, SettingState::Unknown, Explanation::verbatim(error))
        }
    }
}

/// The system's SIP configuration.
#[cfg(target_os = "macos")]
pub struct SystemCsrConfig;

#[cfg(target_os = "macos")]
impl CsrConfig for SystemCsrConfig {
    fn active_config(&self) -> Result<u32, String> {
        system::active_config()
    }
}

#[cfg(target_os = "macos")]
mod system {
    #![allow(unsafe_code)]

    unsafe extern "C" {
        /// In libSystem since macOS 10.11; `csrutil status` calls it.
        fn csr_get_active_config(config: *mut u32) -> i32;
    }

    pub(super) fn active_config() -> Result<u32, String> {
        let mut config = 0_u32;
        // SAFETY: `config` is a valid out pointer for the call.
        let result = unsafe { csr_get_active_config(&raw mut config) };
        if result == 0 {
            Ok(config)
        } else {
            Err(format!(
                "(System Integrity Protection): expected its configuration | received: error {result}"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A SIP configuration that gives one answer.
    struct FakeCsrConfig(Result<u32, String>);

    impl CsrConfig for FakeCsrConfig {
        fn active_config(&self) -> Result<u32, String> {
            self.0.clone()
        }
    }

    #[test]
    fn integrity_protection_on_off_and_unknown() {
        let cases = [
            (Ok(0), SettingState::On),
            // Unapproved kernel extensions alone do not reach the agent.
            (Ok(0x1), SettingState::On),
            (Ok(0x4), SettingState::Off),
            (Ok(0x7f), SettingState::Off),
            (Err("(System Integrity Protection): error 1".to_owned()), SettingState::Unknown),
        ];
        for (answer, expected) in cases {
            let reading = integrity_protection(&FakeCsrConfig(answer.clone()));
            assert_eq!(
                reading.state, expected,
                "(csr config {answer:?}): expected {expected:?} | received: {reading:?}"
            );
        }
        let off = integrity_protection(&FakeCsrConfig(Ok(0x4 | 0x8)));
        assert_eq!(off.detail, "allows task_for_pid, kernel debugger");
    }

    #[test]
    fn file_vault_is_unknown_and_says_why() {
        let reading = disk_encryption();
        assert_eq!(reading.state, SettingState::Unknown);
        assert!(reading.detail.contains("fdesetup"), "(detail): {}", reading.detail);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_system_call_answers() {
        let config = SystemCsrConfig.active_config();
        assert!(
            config.is_ok(),
            "(csr_get_active_config): expected an answer | received: {config:?}"
        );
    }
}
