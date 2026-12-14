// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: BitLocker on the volume of the state directory, from the shell's
//! `System.Volume.BitLockerProtection` property, and hibernation, from the power
//! capabilities. Both read without elevation: the BitLocker WMI class
//! (`Win32_EncryptableVolume`) needs an administrator, the shell property does not.

use std::path::Path;

use super::{MachineSetting, SettingReading, SettingState};

/// Reads the shell's BitLocker property of a volume.
pub trait BitLockerProperty {
    /// `System.Volume.BitLockerProtection` of the volume whose root is `volume_root`, such
    /// as `C:\`; `None` when the shell has no value for it.
    ///
    /// # Errors
    /// The shell could not be asked.
    fn protection(&self, volume_root: &str) -> Result<Option<i32>, String>;
}

/// What the power capabilities say of hibernation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HibernationCapability {
    /// The machine can hibernate (S4).
    pub supported: bool,
    /// The hibernation file is there: hibernation is turned on.
    pub file_present: bool,
}

/// Reads the power capabilities.
pub trait PowerCapabilities {
    /// What they say of hibernation.
    ///
    /// # Errors
    /// The system did not answer.
    fn hibernation(&self) -> Result<HibernationCapability, String>;
}

/// The root of the volume `directory` is on, as `C:\`; `None` for a share or a path
/// without a drive letter. Read from the text, so it works the same on every system.
#[must_use]
pub fn volume_root(directory: &Path) -> Option<String> {
    let text = directory.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let mut characters = text.chars();
    match (characters.next(), characters.next()) {
        (Some(letter), Some(':')) if letter.is_ascii_alphabetic() => {
            Some(format!("{}:\\", letter.to_ascii_uppercase()))
        }
        _ => None,
    }
}

/// BitLocker on the volume that holds `directory`. The values of the property are the
/// ones Explorer shows: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 on and
/// locked, 8 waiting for activation (encrypted with a key kept in the clear), 0 a volume
/// BitLocker cannot encrypt.
#[must_use]
pub fn disk_encryption(property: &dyn BitLockerProperty, directory: &Path) -> SettingReading {
    let setting = MachineSetting::DiskEncryption;
    let Some(root) = volume_root(directory) else {
        return SettingReading::new(
            setting,
            SettingState::Unknown,
            format!("{} is not on a drive letter", directory.display()),
        );
    };
    let (state, detail) = match property.protection(&root) {
        Ok(Some(1 | 6)) => (SettingState::On, format!("BitLocker on {root}")),
        Ok(Some(3)) => (SettingState::Off, format!("BitLocker is still encrypting {root}")),
        Ok(Some(2)) => (SettingState::Off, format!("BitLocker is off on {root}")),
        Ok(Some(4)) => (SettingState::Off, format!("BitLocker is decrypting {root}")),
        Ok(Some(5)) => (SettingState::Off, format!("BitLocker is suspended on {root}")),
        Ok(Some(8)) => (
            SettingState::Off,
            format!("BitLocker waits for activation on {root}: its key is kept in the clear"),
        ),
        Ok(Some(0)) => (SettingState::Off, format!("{root} cannot use BitLocker")),
        Ok(Some(other)) => {
            (SettingState::Unknown, format!("the shell gives {root} the BitLocker value {other}"))
        }
        Ok(None) => (SettingState::Unknown, format!("the shell has no BitLocker value for {root}")),
        Err(error) => (SettingState::Unknown, error),
    };
    SettingReading::new(setting, state, detail)
}

/// Hibernation: on when the machine can hibernate and the hibernation file is there.
#[must_use]
pub fn hibernation(power: &dyn PowerCapabilities) -> SettingReading {
    let setting = MachineSetting::Hibernation;
    match power.hibernation() {
        Ok(HibernationCapability { supported: true, file_present: true }) => {
            SettingReading::new(setting, SettingState::On, "memory is written to hiberfil.sys")
        }
        Ok(HibernationCapability { supported: false, .. }) => {
            SettingReading::new(setting, SettingState::Off, "this machine cannot hibernate")
        }
        Ok(HibernationCapability { file_present: false, .. }) => {
            SettingReading::new(setting, SettingState::Off, "turned off")
        }
        Err(error) => SettingReading::new(setting, SettingState::Unknown, error),
    }
}

/// The shell's property, read on a thread of its own in the multithreaded COM apartment, so
/// that the caller's thread keeps whatever COM state it has.
#[cfg(windows)]
pub struct ShellBitLockerProperty;

#[cfg(windows)]
impl BitLockerProperty for ShellBitLockerProperty {
    fn protection(&self, volume_root: &str) -> Result<Option<i32>, String> {
        let root = volume_root.to_owned();
        std::thread::Builder::new()
            .name("bitlocker-property".to_owned())
            .spawn(move || system::bitlocker_protection(&root))
            .map_err(|error| {
                format!("(BitLocker): expected a thread to ask the shell | received: {error}")
            })?
            .join()
            .unwrap_or_else(|_| {
                Err("(BitLocker): expected the shell to answer | received: a panic".to_owned())
            })
    }
}

/// The system's power capabilities.
#[cfg(windows)]
pub struct SystemPowerCapabilities;

#[cfg(windows)]
impl PowerCapabilities for SystemPowerCapabilities {
    fn hibernation(&self) -> Result<HibernationCapability, String> {
        system::hibernation_capability()
    }
}

#[cfg(windows)]
mod system {
    #![allow(unsafe_code)]

    use windows::Win32::Foundation::PROPERTYKEY;
    use windows::Win32::System::Com::StructuredStorage::{
        PropVariantClear, PropVariantToInt32WithDefault,
    };
    use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
    use windows::Win32::UI::Shell::PropertiesSystem::{
        GPS_DEFAULT, IPropertyStore, PSGetPropertyKeyFromName, SHGetPropertyStoreFromParsingName,
    };
    use windows::core::{HSTRING, w};
    use windows_sys::Win32::System::Power::{GetPwrCapabilities, SYSTEM_POWER_CAPABILITIES};

    use super::HibernationCapability;

    /// What the property holds when it holds no number.
    const NO_VALUE: i32 = -1;

    /// The shell's `System.Volume.BitLockerProtection` of `root`. Runs on a thread that
    /// joins no apartment before it.
    pub(super) fn bitlocker_protection(root: &str) -> Result<Option<i32>, String> {
        let failed = |error: windows::core::Error| {
            format!("(BitLocker of {root}): expected the shell's answer | received: {error}")
        };
        // SAFETY: the thread is new and joins the multithreaded apartment once; it leaves
        // it below, after the last COM object is released.
        unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok().map_err(failed)?;
        let read = (|| -> windows::core::Result<Option<i32>> {
            let mut key = PROPERTYKEY::default();
            // SAFETY: the name is a static wide string and `key` is a valid out pointer.
            unsafe {
                PSGetPropertyKeyFromName(w!("System.Volume.BitLockerProtection"), &raw mut key)
            }?;
            // SAFETY: the path is a valid wide string for the call's duration; no bind
            // context is passed.
            let store: IPropertyStore = unsafe {
                SHGetPropertyStoreFromParsingName(&HSTRING::from(root), None, GPS_DEFAULT)
            }?;
            // SAFETY: `key` was filled in above.
            let mut value = unsafe { store.GetValue(&raw const key) }?;
            // SAFETY: `value` is the variant the store returned.
            let number = unsafe { PropVariantToInt32WithDefault(&raw const value, NO_VALUE) };
            // SAFETY: `value` is released once, after its last read.
            let _ = unsafe { PropVariantClear(&raw mut value) };
            Ok((number != NO_VALUE).then_some(number))
        })()
        // Turned into text here: a COM error holds the thread's `IErrorInfo`, which must be
        // released before the apartment is left.
        .map_err(failed);
        // SAFETY: matches the `CoInitializeEx` above, on the same thread, after `store`,
        // `value` and any error were dropped.
        unsafe { CoUninitialize() };
        read
    }

    /// What `GetPwrCapabilities` says of hibernation.
    pub(super) fn hibernation_capability() -> Result<HibernationCapability, String> {
        // SAFETY: an all-zero structure of booleans and integers is valid.
        let mut capabilities: SYSTEM_POWER_CAPABILITIES = unsafe { std::mem::zeroed() };
        // SAFETY: `capabilities` is a valid structure for the call to fill.
        if unsafe { GetPwrCapabilities(&raw mut capabilities) } == 0 {
            return Err(format!(
                "(hibernation): expected the power capabilities | received: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(HibernationCapability {
            supported: capabilities.SystemS4 != 0,
            file_present: capabilities.HiberFilePresent != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::path::PathBuf;

    use super::*;

    /// A shell that gives one answer and records the volumes it was asked about.
    struct FakeBitLockerProperty {
        answer: Result<Option<i32>, String>,
        asked: RefCell<Vec<String>>,
    }

    impl FakeBitLockerProperty {
        fn answering(answer: Result<Option<i32>, String>) -> Self {
            Self { answer, asked: RefCell::new(Vec::new()) }
        }
    }

    impl BitLockerProperty for FakeBitLockerProperty {
        fn protection(&self, volume_root: &str) -> Result<Option<i32>, String> {
            self.asked.borrow_mut().push(volume_root.to_owned());
            self.answer.clone()
        }
    }

    /// Power capabilities that give one answer.
    struct FakePowerCapabilities(Result<HibernationCapability, String>);

    impl PowerCapabilities for FakePowerCapabilities {
        fn hibernation(&self) -> Result<HibernationCapability, String> {
            self.0.clone()
        }
    }

    fn state_dir() -> PathBuf {
        PathBuf::from(r"c:\Users\ana\AppData\Local\chaveiro\state")
    }

    #[test]
    fn bitlocker_on_off_and_unknown() {
        let cases = [
            (Ok(Some(1)), SettingState::On),
            (Ok(Some(6)), SettingState::On),
            (Ok(Some(2)), SettingState::Off),
            (Ok(Some(5)), SettingState::Off),
            (Ok(Some(8)), SettingState::Off),
            (Ok(Some(0)), SettingState::Off),
            (Ok(Some(42)), SettingState::Unknown),
            (Ok(None), SettingState::Unknown),
            (Err("(BitLocker of C:\\): access denied".to_owned()), SettingState::Unknown),
        ];
        for (answer, expected) in cases {
            let shell = FakeBitLockerProperty::answering(answer.clone());
            let reading = disk_encryption(&shell, &state_dir());
            assert_eq!(
                reading.state, expected,
                "(BitLocker answer {answer:?}): expected {expected:?} | received: {reading:?}"
            );
            assert_eq!(shell.asked.borrow().as_slice(), ["C:\\"], "(volume asked about)");
        }
    }

    #[test]
    fn a_directory_without_a_drive_letter_is_unknown_without_asking() {
        let shell = FakeBitLockerProperty::answering(Ok(Some(1)));
        let reading = disk_encryption(&shell, Path::new(r"\\server\share\chaveiro"));
        assert_eq!(reading.state, SettingState::Unknown);
        assert!(shell.asked.borrow().is_empty(), "(share): expected the shell not asked");
        assert_eq!(volume_root(Path::new(r"\\?\D:\state")).as_deref(), Some("D:\\"));
    }

    #[test]
    fn hibernation_on_off_and_unknown() {
        let cases = [
            (Ok(HibernationCapability { supported: true, file_present: true }), SettingState::On),
            (Ok(HibernationCapability { supported: true, file_present: false }), SettingState::Off),
            (
                Ok(HibernationCapability { supported: false, file_present: false }),
                SettingState::Off,
            ),
            (Err("(hibernation): no answer".to_owned()), SettingState::Unknown),
        ];
        for (answer, expected) in cases {
            let reading = hibernation(&FakePowerCapabilities(answer.clone()));
            assert_eq!(
                reading.state, expected,
                "(power capabilities {answer:?}): expected {expected:?} | received: {reading:?}"
            );
        }
    }

    /// The real readers answer on this machine without elevation, whatever they say.
    #[cfg(windows)]
    #[test]
    fn the_system_readers_answer_without_elevation() {
        let reading = disk_encryption(&ShellBitLockerProperty, &std::env::temp_dir());
        assert!(
            reading.state != SettingState::Unknown || !reading.detail.contains("expected"),
            "(BitLocker of the temporary directory): expected an answer | received: {reading:?}"
        );
        let power = SystemPowerCapabilities.hibernation();
        assert!(power.is_ok(), "(power capabilities): expected an answer | received: {power:?}");
    }
}
