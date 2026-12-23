// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: BitLocker on the volume of a directory, from the shell's
//! `System.Volume.BitLockerProtection` property, and hibernation, from the power
//! capabilities. Both read without elevation: the BitLocker WMI class
//! (`Win32_EncryptableVolume`) needs an administrator, the shell property does not.

use chaveiro_core::explanation::Explanation;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::Path;

use super::{MachineSetting, SettingReading, SettingState};
#[cfg(any(windows, test))]
use crate::credentials::without_verbatim_prefix;

/// Reads the shell's BitLocker property of a volume.
pub trait BitLockerProperty {
    /// `System.Volume.BitLockerProtection` of the volume whose root is `volume_root`, such
    /// as `C:\`; `None` when the shell has no value for it.
    ///
    /// # Errors
    /// The shell could not be asked.
    fn protection(&self, volume_root: &str) -> Result<Option<i32>, String>;
}

/// Asks `property` about each volume once and repeats its answer, for one reading of the
/// settings: the directories read are normally on one volume, and the shell is slow.
pub struct OncePerVolume<'a> {
    property: &'a dyn BitLockerProperty,
    answers: RefCell<BTreeMap<String, Result<Option<i32>, String>>>,
}

impl<'a> OncePerVolume<'a> {
    /// Nothing asked yet.
    #[must_use]
    pub fn new(property: &'a dyn BitLockerProperty) -> Self {
        Self { property, answers: RefCell::new(BTreeMap::new()) }
    }
}

impl BitLockerProperty for OncePerVolume<'_> {
    fn protection(&self, volume_root: &str) -> Result<Option<i32>, String> {
        self.answers
            .borrow_mut()
            .entry(volume_root.to_owned())
            .or_insert_with(|| self.property.protection(volume_root))
            .clone()
    }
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

/// Finds the volume a directory is on.
pub trait VolumeOfPath {
    /// The root of the volume that holds `directory`, as `C:\`, the folder a volume is
    /// mounted on (`C:\data\`), or a share (`\\server\share\`).
    ///
    /// # Errors
    /// The system could not tell.
    fn volume_root(&self, directory: &Path) -> Result<String, String>;
}

/// BitLocker on the volume that holds `directory`. The values of the property are the
/// ones Explorer shows: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 on and
/// locked, 8 waiting for activation (encrypted with a key kept in the clear), 0 a volume
/// BitLocker cannot encrypt.
#[must_use]
pub fn disk_encryption(
    volumes: &dyn VolumeOfPath,
    property: &dyn BitLockerProperty,
    directory: &Path,
) -> SettingReading {
    let setting = MachineSetting::DiskEncryption;
    let root = match volumes.volume_root(directory) {
        Ok(root) => root,
        Err(error) => {
            return SettingReading::new(
                setting,
                SettingState::Unknown,
                Explanation::verbatim(error),
            );
        }
    };
    // BitLocker is a property of a local volume; a share's encryption is the server's.
    if root.starts_with(r"\\") {
        return SettingReading::new(
            setting,
            SettingState::Unknown,
            Explanation::OnShare { directory: directory.display().to_string(), root },
        );
    }
    let (state, why) = match property.protection(&root) {
        Ok(Some(1 | 6)) => (SettingState::On, Explanation::BitLockerOn { root }),
        Ok(Some(3)) => (SettingState::Off, Explanation::BitLockerEncrypting { root }),
        Ok(Some(2)) => (SettingState::Off, Explanation::BitLockerOff { root }),
        Ok(Some(4)) => (SettingState::Off, Explanation::BitLockerDecrypting { root }),
        Ok(Some(5)) => (SettingState::Off, Explanation::BitLockerSuspended { root }),
        Ok(Some(8)) => (SettingState::Off, Explanation::BitLockerWaitingActivation { root }),
        Ok(Some(0)) => (SettingState::Off, Explanation::BitLockerImpossible { root }),
        Ok(Some(other)) => (
            SettingState::Unknown,
            Explanation::BitLockerUnknownValue { root, value: other.to_string() },
        ),
        Ok(None) => (SettingState::Unknown, Explanation::BitLockerNoValue { root }),
        Err(error) => (SettingState::Unknown, Explanation::verbatim(error)),
    };
    SettingReading::new(setting, state, why)
}

/// Hibernation: on when the machine can hibernate and the hibernation file is there.
#[must_use]
pub fn hibernation(power: &dyn PowerCapabilities) -> SettingReading {
    let setting = MachineSetting::Hibernation;
    match power.hibernation() {
        Ok(HibernationCapability { supported: true, file_present: true }) => {
            SettingReading::new(setting, SettingState::On, Explanation::Hibernates)
        }
        Ok(HibernationCapability { supported: false, .. }) => {
            SettingReading::new(setting, SettingState::Off, Explanation::CannotHibernate)
        }
        Ok(HibernationCapability { file_present: false, .. }) => {
            SettingReading::new(setting, SettingState::Off, Explanation::TurnedOff)
        }
        Err(error) => {
            SettingReading::new(setting, SettingState::Unknown, Explanation::verbatim(error))
        }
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

/// The system's volumes: the directory's real path, through junctions and links, then the
/// volume that path is on, so a folder a volume is mounted on gives that volume. A
/// directory not made yet is on the volume of its nearest parent that is.
#[cfg(windows)]
pub struct SystemVolumes;

#[cfg(windows)]
impl VolumeOfPath for SystemVolumes {
    fn volume_root(&self, directory: &Path) -> Result<String, String> {
        let existing = super::nearest_existing_directory(directory);
        let canonical = std::fs::canonicalize(existing).map_err(|error| {
            format!(
                "(volume of {}): expected its real path | received: {error}",
                existing.display()
            )
        })?;
        let canonical = canonical.to_string_lossy();
        let path = without_verbatim_prefix(&canonical);
        system::volume_path_name(&path).map_err(|error| {
            format!("(volume of {path}): expected the volume it is on | received: {error}")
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
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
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

    /// `GetVolumePathNameW` of `path`: the root of the volume it is on, ending in `\`.
    pub(super) fn volume_path_name(path: &str) -> std::io::Result<String> {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        // The volume's root is never longer than the path it holds; MAX_PATH at least, as
        // the documentation suggests.
        let mut root = vec![0_u16; wide.len().max(261)];
        let capacity = u32::try_from(root.len()).map_err(std::io::Error::other)?;
        // SAFETY: `wide` ends in a NUL, and `root` holds `capacity` characters.
        if unsafe { GetVolumePathNameW(wide.as_ptr(), root.as_mut_ptr(), capacity) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let root = root.split(|&unit| unit == 0).next().unwrap_or_default();
        Ok(String::from_utf16_lossy(root))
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

    /// A system that puts every directory on one volume, or cannot tell.
    struct FakeVolumeOfPath(Result<String, String>);

    impl VolumeOfPath for FakeVolumeOfPath {
        fn volume_root(&self, _directory: &Path) -> Result<String, String> {
            self.0.clone()
        }
    }

    fn on_c() -> FakeVolumeOfPath {
        FakeVolumeOfPath(Ok("C:\\".to_owned()))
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
            let reading = disk_encryption(&on_c(), &shell, &state_dir());
            assert_eq!(
                reading.state, expected,
                "(BitLocker answer {answer:?}): expected {expected:?} | received: {reading:?}"
            );
            assert_eq!(shell.asked.borrow().as_slice(), ["C:\\"], "(volume asked about)");
        }
    }

    /// The shell is asked about the volume the system names, which a junction or a mounted
    /// folder can put anywhere, not about the drive letter in the directory's text.
    #[test]
    fn the_shell_is_asked_about_the_volume_the_system_names() {
        let shell = FakeBitLockerProperty::answering(Ok(Some(2)));
        let mounted = FakeVolumeOfPath(Ok(r"C:\data\".to_owned()));
        let reading = disk_encryption(&mounted, &shell, &state_dir());
        assert_eq!(shell.asked.borrow().as_slice(), [r"C:\data\"], "(volume asked about)");
        assert_eq!(
            (reading.state, reading.detail.as_str()),
            (SettingState::Off, r"BitLocker is off on C:\data\")
        );
    }

    #[test]
    fn a_volume_is_asked_about_once_however_many_directories_are_on_it() {
        let shell = FakeBitLockerProperty::answering(Ok(Some(2)));
        let once = OncePerVolume::new(&shell);
        let data = FakeVolumeOfPath(Ok(r"D:\".to_owned()));
        let first = disk_encryption(&on_c(), &once, &state_dir());
        assert_eq!(disk_encryption(&on_c(), &once, &state_dir()), first);
        let other = disk_encryption(&data, &once, &state_dir());
        assert_eq!(other.detail, r"BitLocker is off on D:\");
        assert_eq!(shell.asked.borrow().as_slice(), [r"C:\", r"D:\"], "(volumes asked about)");
    }

    #[test]
    fn a_share_or_a_volume_that_cannot_be_found_is_unknown_without_asking() {
        let cases = [
            (
                FakeVolumeOfPath(Ok(r"\\server\share\".to_owned())),
                r"c:\Users\ana\AppData\Local\chaveiro\state is on the share \\server\share\",
            ),
            (FakeVolumeOfPath(Err("(volume of x): denied".to_owned())), "(volume of x): denied"),
        ];
        for (volumes, detail) in cases {
            let shell = FakeBitLockerProperty::answering(Ok(Some(1)));
            let reading = disk_encryption(&volumes, &shell, &state_dir());
            assert_eq!(
                (reading.state, reading.detail.as_str()),
                (SettingState::Unknown, detail),
                "(volume {:?}): expected unknown | received: {reading:?}",
                volumes.0
            );
            assert!(
                shell.asked.borrow().is_empty(),
                "(volume {:?}): expected the shell not asked",
                volumes.0
            );
        }
    }

    #[test]
    fn a_canonical_path_loses_its_verbatim_prefix() {
        assert_eq!(without_verbatim_prefix(r"\\?\D:\state"), r"D:\state");
        assert_eq!(without_verbatim_prefix(r"\\?\UNC\server\share\x"), r"\\server\share\x");
        assert_eq!(without_verbatim_prefix(r"C:\state"), r"C:\state");
    }

    /// The real volume of a directory comes from its real path: a relative path, whose
    /// text names no drive, a directory not made yet, and one behind a junction are all on
    /// the volume of the directory they stand for.
    #[cfg(windows)]
    #[test]
    fn the_system_names_the_volume_of_a_real_path() {
        let scratch =
            std::env::temp_dir().join(format!("chaveiro-volume-of-path-{}", std::process::id()));
        let target = scratch.join("target");
        std::fs::create_dir_all(&target).unwrap();
        let expected = SystemVolumes.volume_root(&target).unwrap();
        assert!(
            expected.ends_with('\\') && !expected.starts_with(r"\\?\"),
            "(volume of {}): expected a root such as C:\\ | received: {expected:?}",
            target.display()
        );
        let current = SystemVolumes.volume_root(Path::new(".")).unwrap();
        let current_dir = std::env::current_dir().unwrap();
        assert!(
            without_verbatim_prefix(
                &std::fs::canonicalize(&current_dir).unwrap().to_string_lossy()
            )
            .to_lowercase()
            .starts_with(&current.to_lowercase()),
            "(volume of .): expected the root of {} | received: {current:?}",
            current_dir.display()
        );
        let not_made = target.join("not").join("made");
        assert_eq!(
            SystemVolumes.volume_root(&not_made).unwrap(),
            expected,
            "(volume of a directory not made yet)"
        );
        // A junction is followed to its target, whatever its own text says.
        let junction = scratch.join("junction");
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(made.status.success(), "(mklink /J): expected a junction | received: {made:?}");
        assert_eq!(
            SystemVolumes.volume_root(&junction).unwrap(),
            expected,
            "(volume behind a junction)"
        );
        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(&scratch).unwrap();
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
        let reading =
            disk_encryption(&SystemVolumes, &ShellBitLockerProperty, &std::env::temp_dir());
        assert!(
            reading.state != SettingState::Unknown || !reading.detail.contains("expected"),
            "(BitLocker of the temporary directory): expected an answer | received: {reading:?}"
        );
        let power = SystemPowerCapabilities.hibernation();
        assert!(power.is_ok(), "(power capabilities): expected an answer | received: {power:?}");
    }
}
