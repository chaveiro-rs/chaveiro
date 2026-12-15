// SPDX-License-Identifier: GPL-3.0-or-later

//! `ncrypt.dll` and the Platform Crypto Provider, loaded when a TPM key is first served and
//! called through function pointers.
//!
//! The library is not linked: an agent whose configuration has no TPM key never loads it,
//! and a machine without a TPM reports that as the reason the key is not served.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ECCPUBLIC_BLOB, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALGORITHM_PROPERTY,
    NCRYPT_ALLOW_EXPORT_FLAG, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_EXPORT_POLICY_PROPERTY,
    NCRYPT_IMPL_HARDWARE_FLAG, NCRYPT_IMPL_TYPE_PROPERTY, NCRYPT_PCP_EXPORT_ALLOWED_PROPERTY,
    NCRYPT_PCP_PASSWORD_REQUIRED_PROPERTY, NCRYPT_PCP_TPM_VERSION_PROPERTY, NCRYPT_PIN_PROPERTY,
    NCRYPT_SILENT_FLAG,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::{HRESULT, PCWSTR};
use zeroize::Zeroizing;

use super::{
    P256_SIGNATURE_LENGTH, TpmFailure, TpmKeyDescription, TpmKeyStore, failure_from_hresult,
    point_from_ecc_public_blob,
};
use crate::win32::wide;

type OpenStorageProviderFn = unsafe extern "system" fn(*mut usize, PCWSTR, u32) -> HRESULT;
type CreatePersistedKeyFn =
    unsafe extern "system" fn(usize, *mut usize, PCWSTR, PCWSTR, u32, u32) -> HRESULT;
type OpenKeyFn = unsafe extern "system" fn(usize, *mut usize, PCWSTR, u32, u32) -> HRESULT;
type SetPropertyFn = unsafe extern "system" fn(usize, PCWSTR, *const u8, u32, u32) -> HRESULT;
type GetPropertyFn =
    unsafe extern "system" fn(usize, PCWSTR, *mut u8, u32, *mut u32, u32) -> HRESULT;
type FinalizeKeyFn = unsafe extern "system" fn(usize, u32) -> HRESULT;
type ExportKeyFn = unsafe extern "system" fn(
    usize,
    usize,
    PCWSTR,
    *const c_void,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> HRESULT;
type SignHashFn = unsafe extern "system" fn(
    usize,
    *const c_void,
    *const u8,
    u32,
    *mut u8,
    u32,
    *mut u32,
    u32,
) -> HRESULT;
type DeleteKeyFn = unsafe extern "system" fn(usize, u32) -> HRESULT;
type FreeObjectFn = unsafe extern "system" fn(usize) -> HRESULT;

/// Looks up the export `$name` of `$module` as a function of type `$type`.
macro_rules! export {
    ($module:expr, $name:literal, $type:ty) => {{
        // SAFETY: `$module` is a loaded library and the name is a NUL-terminated ANSI
        // string.
        let found = unsafe { GetProcAddress($module, concat!($name, "\0").as_ptr()) };
        let Some(found) = found else {
            return Err(TpmFailure::NoTpm(format!(
                "(ncrypt.dll): expected an export named {} | received: none",
                $name
            )));
        };
        // SAFETY: `ncrypt.h` declares this export with the signature of `$type`; both are
        // `extern "system"` function pointers of the same size.
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(found) }
    }};
}

/// The calls of `ncrypt.dll` this module makes.
struct Api {
    open_storage_provider: OpenStorageProviderFn,
    create_persisted_key: CreatePersistedKeyFn,
    open_key: OpenKeyFn,
    set_property: SetPropertyFn,
    get_property: GetPropertyFn,
    finalize_key: FinalizeKeyFn,
    export_key: ExportKeyFn,
    sign_hash: SignHashFn,
    delete_key: DeleteKeyFn,
    free_object: FreeObjectFn,
}

/// The Platform Crypto Provider of this machine: the TPM.
pub struct SystemTpm {
    api: Api,
    /// The provider handle. Provider handles may be used from several threads.
    provider: usize,
}

/// An NCrypt handle (a provider's or a key's), freed on drop.
struct Handle<'api> {
    api: &'api Api,
    value: usize,
}

impl Drop for Handle<'_> {
    fn drop(&mut self) {
        // SAFETY: `value` is a handle this program opened and has not freed.
        unsafe { (self.api.free_object)(self.value) };
    }
}

/// Maps a call's `HRESULT` to success or the failure it means.
fn check(call: &'static str, result: HRESULT) -> Result<(), TpmFailure> {
    if result >= 0 { Ok(()) } else { Err(failure_from_hresult(call, result as u32)) }
}

impl SystemTpm {
    /// Loads `ncrypt.dll` from System32 and opens the Platform Crypto Provider.
    ///
    /// # Errors
    ///
    /// [`TpmFailure::NoTpm`] with the reason, as `(what): expected … | received: …`, when the
    /// library cannot load, the provider does not open, it is not hardware, or the TPM it
    /// fronts is not version 2.0.
    pub fn open() -> Result<Self, TpmFailure> {
        let name = wide("ncrypt.dll");
        // SAFETY: `name` is NUL-terminated and outlives the call; the search is limited to
        // System32, so no copy beside the program or in the working directory loads.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(TpmFailure::NoTpm(
                "(ncrypt.dll): expected the Windows cryptography library | received: it does not load"
                    .to_owned(),
            ));
        }
        let api = Api {
            open_storage_provider: export!(
                module,
                "NCryptOpenStorageProvider",
                OpenStorageProviderFn
            ),
            create_persisted_key: export!(module, "NCryptCreatePersistedKey", CreatePersistedKeyFn),
            open_key: export!(module, "NCryptOpenKey", OpenKeyFn),
            set_property: export!(module, "NCryptSetProperty", SetPropertyFn),
            get_property: export!(module, "NCryptGetProperty", GetPropertyFn),
            finalize_key: export!(module, "NCryptFinalizeKey", FinalizeKeyFn),
            export_key: export!(module, "NCryptExportKey", ExportKeyFn),
            sign_hash: export!(module, "NCryptSignHash", SignHashFn),
            delete_key: export!(module, "NCryptDeleteKey", DeleteKeyFn),
            free_object: export!(module, "NCryptFreeObject", FreeObjectFn),
        };
        let mut provider = 0usize;
        // SAFETY: `provider` is a valid out pointer and the provider name is a constant
        // NUL-terminated wide string.
        let result = unsafe {
            (api.open_storage_provider)(&raw mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0)
        };
        if result < 0 {
            return Err(TpmFailure::NoTpm(format!(
                "(Microsoft Platform Crypto Provider): expected a TPM 2.0 | received: the provider does not open (HRESULT {:#010x}); this machine has no TPM, or it is off or disabled",
                result as u32
            )));
        }
        let this = Self { api, provider };
        this.check_provider_is_a_tpm_2()?;
        Ok(this)
    }

    /// Refuses a provider that is software or fronts a TPM 1.2, which has no ECC.
    fn check_provider_is_a_tpm_2(&self) -> Result<(), TpmFailure> {
        let refused = |received: String| {
            TpmFailure::NoTpm(format!(
                "(Microsoft Platform Crypto Provider): expected a hardware TPM 2.0 | received: {received}"
            ))
        };
        if let Ok(implementation) = self.dword(self.provider, NCRYPT_IMPL_TYPE_PROPERTY)
            && implementation & NCRYPT_IMPL_HARDWARE_FLAG == 0
        {
            return Err(refused(format!(
                "a provider that is not hardware (type {implementation:#x})"
            )));
        }
        if let Ok(version) = self.dword(self.provider, NCRYPT_PCP_TPM_VERSION_PROPERTY)
            && version != 2
        {
            return Err(refused(format!("TPM version {version}")));
        }
        Ok(())
    }

    /// Reads a `DWORD` property of `object`.
    fn dword(&self, object: usize, property: PCWSTR) -> Result<u32, TpmFailure> {
        let mut value = [0u8; 4];
        let mut written = 0u32;
        // SAFETY: `value` is a writable buffer of the length given, `written` an out pointer.
        let result = unsafe {
            (self.api.get_property)(object, property, value.as_mut_ptr(), 4, &raw mut written, 0)
        };
        check("NCryptGetProperty", result)?;
        if written != 4 {
            return Err(TpmFailure::Malformed(format!(
                "(NCryptGetProperty): expected a 4-byte value | received: {written} bytes"
            )));
        }
        Ok(u32::from_le_bytes(value))
    }

    /// Reads a string property of `object`.
    fn string(&self, object: usize, property: PCWSTR) -> Result<String, TpmFailure> {
        let mut buffer = [0u8; 128];
        let mut written = 0u32;
        // SAFETY: `buffer` is writable for its length, `written` an out pointer.
        let result = unsafe {
            (self.api.get_property)(
                object,
                property,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &raw mut written,
                0,
            )
        };
        check("NCryptGetProperty", result)?;
        let bytes = buffer.get(..written as usize).unwrap_or_default();
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|unit| *unit != 0)
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }

    /// The key's export policy: the provider's own property, or the Platform Crypto
    /// Provider's `PCP_EXPORT_ALLOWED` when that one is not offered.
    fn export_policy(&self, key: usize) -> Result<u32, TpmFailure> {
        match self.dword(key, NCRYPT_EXPORT_POLICY_PROPERTY) {
            Ok(policy) => Ok(policy),
            Err(first) => match self.dword(key, NCRYPT_PCP_EXPORT_ALLOWED_PROPERTY) {
                Ok(0) => Ok(0),
                Ok(_) => Ok(NCRYPT_ALLOW_EXPORT_FLAG),
                Err(_) => Err(first),
            },
        }
    }

    /// What the provider says about `key`.
    fn describe(&self, key: usize) -> Result<TpmKeyDescription, TpmFailure> {
        let algorithm = self.string(key, NCRYPT_ALGORITHM_PROPERTY)?;
        let export_policy = self.export_policy(key)?;
        // A key whose PIN state cannot be read is taken as having none: a PIN the user asked
        // for is checked against this when the key is made, and a key that wants one says
        // so when it is used.
        let pin_required =
            self.dword(key, NCRYPT_PCP_PASSWORD_REQUIRED_PROPERTY).is_ok_and(|value| value != 0);
        let mut needed = 0u32;
        // SAFETY: a null output buffer asks for the size, written to `needed`.
        let result = unsafe {
            (self.api.export_key)(
                key,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                ptr::null(),
                ptr::null_mut(),
                0,
                &raw mut needed,
                0,
            )
        };
        check("NCryptExportKey", result)?;
        let mut blob = vec![0u8; needed as usize];
        let mut written = 0u32;
        // SAFETY: `blob` is writable for `needed` bytes; a public blob needs no export key.
        let result = unsafe {
            (self.api.export_key)(
                key,
                0,
                BCRYPT_ECCPUBLIC_BLOB,
                ptr::null(),
                blob.as_mut_ptr(),
                needed,
                &raw mut written,
                0,
            )
        };
        check("NCryptExportKey", result)?;
        blob.truncate(written as usize);
        let public_point = point_from_ecc_public_blob(&blob).map_err(TpmFailure::Malformed)?;
        Ok(TpmKeyDescription { algorithm, export_policy, public_point, pin_required })
    }

    /// Sets the PIN of `key`, as a NUL-terminated UTF-16 string. The copy is wiped after.
    fn set_pin(&self, key: usize, pin: &str) -> Result<(), TpmFailure> {
        let units: Zeroizing<Vec<u16>> = Zeroizing::new(wide(pin));
        let length = units.len() * 2;
        // SAFETY: the pointer and length describe `units`, which outlives the call; the
        // property takes a NUL-terminated wide string, which `wide` makes.
        let result = unsafe {
            (self.api.set_property)(
                key,
                NCRYPT_PIN_PROPERTY,
                units.as_ptr().cast::<u8>(),
                length as u32,
                NCRYPT_SILENT_FLAG,
            )
        };
        check("NCryptSetProperty", result)
    }

    fn open_handle(&self, key_name: &str) -> Result<Handle<'_>, TpmFailure> {
        let name = wide(key_name);
        let mut key = 0usize;
        // SAFETY: `key` is an out pointer and `name` is NUL-terminated and outlives the call.
        let result = unsafe {
            (self.api.open_key)(self.provider, &raw mut key, name.as_ptr(), 0, NCRYPT_SILENT_FLAG)
        };
        check("NCryptOpenKey", result)?;
        Ok(Handle { api: &self.api, value: key })
    }
}

impl Drop for SystemTpm {
    fn drop(&mut self) {
        // SAFETY: the provider handle was opened by `open` and is freed once.
        unsafe { (self.api.free_object)(self.provider) };
    }
}

impl TpmKeyStore for SystemTpm {
    fn create_key(
        &self,
        key_name: &str,
        pin: Option<&str>,
    ) -> Result<TpmKeyDescription, TpmFailure> {
        let name = wide(key_name);
        let mut key = 0usize;
        // SAFETY: `key` is an out pointer, the algorithm is a constant wide string and `name`
        // is NUL-terminated and outlives the call. No overwrite flag: a key of that name
        // is `NTE_EXISTS`, never replaced.
        let result = unsafe {
            (self.api.create_persisted_key)(
                self.provider,
                &raw mut key,
                NCRYPT_ECDSA_P256_ALGORITHM,
                name.as_ptr(),
                0,
                0,
            )
        };
        check("NCryptCreatePersistedKey", result)?;
        // The handle frees the key if it is not finalized: an unfinished key is discarded.
        let handle = Handle { api: &self.api, value: key };

        // Export policy none, asked for explicitly. A provider that does not take the
        // property keeps its own policy, which is read back below.
        let none = 0u32.to_le_bytes();
        // SAFETY: `none` is a 4-byte buffer that outlives the call.
        let result = unsafe {
            (self.api.set_property)(
                handle.value,
                NCRYPT_EXPORT_POLICY_PROPERTY,
                none.as_ptr(),
                4,
                0,
            )
        };
        if let Err(failure) = check("NCryptSetProperty", result)
            && !matches!(failure, TpmFailure::Unsupported { .. })
        {
            return Err(failure);
        }
        if let Some(pin) = pin {
            self.set_pin(handle.value, pin)?;
        }
        // SAFETY: `handle.value` is an unfinalized key this call made.
        let result = unsafe { (self.api.finalize_key)(handle.value, NCRYPT_SILENT_FLAG) };
        check("NCryptFinalizeKey", result)?;

        match self.describe(handle.value) {
            Ok(description) => Ok(description),
            Err(failure) => {
                // The key exists now and the caller never learns its description: do not
                // leave one behind that nothing lists.
                let _ = self.delete_key(key_name);
                Err(failure)
            }
        }
    }

    fn open_key(&self, key_name: &str) -> Result<TpmKeyDescription, TpmFailure> {
        let handle = self.open_handle(key_name)?;
        self.describe(handle.value)
    }

    fn sign_digest(
        &self,
        key_name: &str,
        digest: &[u8; 32],
        pin: Option<&str>,
    ) -> Result<Vec<u8>, TpmFailure> {
        let handle = self.open_handle(key_name)?;
        if let Some(pin) = pin {
            self.set_pin(handle.value, pin)?;
        }
        let mut signature = vec![0u8; P256_SIGNATURE_LENGTH];
        let mut written = 0u32;
        // SAFETY: `digest` is 32 readable bytes, `signature` is writable for its length and
        // `written` an out pointer. No padding information: ECDSA takes none.
        let result = unsafe {
            (self.api.sign_hash)(
                handle.value,
                ptr::null(),
                digest.as_ptr(),
                digest.len() as u32,
                signature.as_mut_ptr(),
                signature.len() as u32,
                &raw mut written,
                NCRYPT_SILENT_FLAG,
            )
        };
        check("NCryptSignHash", result)?;
        if written as usize != P256_SIGNATURE_LENGTH {
            return Err(TpmFailure::Malformed(format!(
                "(NCryptSignHash): expected a {P256_SIGNATURE_LENGTH}-byte r||s signature | received: {written} bytes"
            )));
        }
        Ok(signature)
    }

    fn delete_key(&self, key_name: &str) -> Result<(), TpmFailure> {
        let handle = self.open_handle(key_name)?;
        // SAFETY: `handle.value` is an open key. On success the call frees the handle, so
        // it is forgotten rather than freed twice.
        let result = unsafe { (self.api.delete_key)(handle.value, NCRYPT_SILENT_FLAG) };
        if result >= 0 {
            std::mem::forget(handle);
        }
        check("NCryptDeleteKey", result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tpm::ECDSA_P256;

    /// The real provider of this machine, opened for real: the outcome depends on whether the
    /// machine has a TPM 2.0, and either is checked. Nothing is created.
    #[test]
    fn the_provider_opens_with_a_tpm_or_refuses_with_the_reason() {
        match SystemTpm::open() {
            Ok(_tpm) => eprintln!("this machine has a TPM 2.0: the provider opened"),
            Err(TpmFailure::NoTpm(reason)) => {
                eprintln!("no TPM here, as the provider says: {reason}");
                assert!(
                    reason.starts_with("(Microsoft Platform Crypto Provider): expected a ")
                        || reason.starts_with("(ncrypt.dll): expected "),
                    "(no TPM): expected the reason to name the provider and what it expected | received: {reason}"
                );
                assert!(reason.contains("| received: "), "(no TPM): received: {reason}");
            }
            Err(other) => {
                panic!("(opening the provider): expected a provider or NoTpm | received: {other:?}")
            }
        }
    }

    /// Needs a TPM 2.0 and leaves a key in it until the end of the test: run it by hand
    /// with `cargo test -p chaveiro-platform tpm_round_trip -- --ignored`.
    #[test]
    #[ignore = "needs a TPM 2.0; makes and deletes a key in it"]
    fn tpm_round_trip_creates_signs_reads_back_and_deletes_a_key() {
        let tpm = SystemTpm::open().expect("(TPM): expected a provider on this machine");
        let name = format!("chaveiro-test-{}", std::process::id());
        let made = tpm.create_key(&name, None).expect("(create): expected a key");
        assert_eq!(made.algorithm, ECDSA_P256);
        assert_eq!(made.export_policy, 0, "(export policy): expected none");
        let read = tpm.open_key(&name).expect("(open): expected the key");
        assert_eq!(read, made);
        let signature = tpm.sign_digest(&name, &[7; 32], None).expect("(sign): expected r||s");
        assert_eq!(signature.len(), P256_SIGNATURE_LENGTH);
        tpm.delete_key(&name).expect("(delete): expected the key gone");
        assert_eq!(tpm.open_key(&name).unwrap_err(), TpmFailure::KeyMissing);
    }
}
