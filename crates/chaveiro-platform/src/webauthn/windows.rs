// SPDX-License-Identifier: GPL-3.0-or-later

//! `webauthn.dll`, loaded when a security key is first served and called through function
//! pointers.
//!
//! The library is not linked: an agent whose configuration has no security key never loads
//! it, and a Windows without it (older than 1903) reports that as the reason the key is not
//! served, rather than failing to start.

#![allow(unsafe_code)]

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Networking::WindowsWebServices::{
    WEBAUTHN_ASSERTION, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_EX,
    WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
    WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use windows_sys::Win32::System::Console::GetConsoleWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{GetDesktopWindow, GetForegroundWindow};
use windows_sys::core::{GUID, HRESULT, PCWSTR};

use super::{AssertionCall, CancellationId, RawAssertion, WebAuthnApi, WebAuthnFailure};
use crate::win32::{export, from_wide_nul, load_system_library, wide};

type GetAssertionFn = unsafe extern "system" fn(
    HWND,
    PCWSTR,
    *const WEBAUTHN_CLIENT_DATA,
    *const WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    *mut *mut WEBAUTHN_ASSERTION,
) -> HRESULT;
type CancelFn = unsafe extern "system" fn(*const GUID) -> HRESULT;
type FreeAssertionFn = unsafe extern "system" fn(*const WEBAUTHN_ASSERTION);
type NewCancellationIdFn = unsafe extern "system" fn(*mut GUID) -> HRESULT;
type ErrorNameFn = unsafe extern "system" fn(HRESULT) -> PCWSTR;
type ApiVersionFn = unsafe extern "system" fn() -> u32;

/// The WebAuthn service of this Windows.
pub struct SystemWebAuthn {
    get_assertion: GetAssertionFn,
    cancel: CancelFn,
    free_assertion: FreeAssertionFn,
    new_cancellation_id: NewCancellationIdFn,
    error_name: ErrorNameFn,
    api_version: ApiVersionFn,
}

impl SystemWebAuthn {
    /// Loads `webauthn.dll` from System32.
    ///
    /// # Errors
    ///
    /// The reason, as `(webauthn.dll): expected … | received: …`, when the library or one of
    /// its exports is missing.
    pub fn load() -> Result<Self, String> {
        let module = load_system_library("webauthn.dll").map_err(|error| {
            format!("(webauthn.dll): expected the library in System32 | received: {error}")
        })?;
        let missing = |name: &str| {
            format!(
                "(webauthn.dll): expected an export named {name} | received: none; this Windows \
                 is older than version 1903"
            )
        };
        // Each type restates the signature `webauthn.h` declares.
        Ok(Self {
            get_assertion: export!(module, "WebAuthNAuthenticatorGetAssertion", GetAssertionFn)
                .map_err(missing)?,
            cancel: export!(module, "WebAuthNCancelCurrentOperation", CancelFn).map_err(missing)?,
            free_assertion: export!(module, "WebAuthNFreeAssertion", FreeAssertionFn)
                .map_err(missing)?,
            new_cancellation_id: export!(module, "WebAuthNGetCancellationId", NewCancellationIdFn)
                .map_err(missing)?,
            error_name: export!(module, "WebAuthNGetErrorName", ErrorNameFn).map_err(missing)?,
            api_version: export!(module, "WebAuthNGetApiVersionNumber", ApiVersionFn)
                .map_err(missing)?,
        })
    }

    /// The version of the WebAuthn API this Windows implements: 1 from Windows 10 1903.
    #[must_use]
    pub fn api_version(&self) -> u32 {
        // SAFETY: the function takes no argument and returns a number.
        unsafe { (self.api_version)() }
    }

    fn failure(&self, hresult: HRESULT) -> WebAuthnFailure {
        // SAFETY: the function takes a number and returns a pointer to a static,
        // NUL-terminated string, or null.
        let name = unsafe { (self.error_name)(hresult) };
        let name = (!name.is_null()).then(|| {
            // SAFETY: not null, and Windows gives a NUL-terminated UTF-16 string.
            unsafe { from_wide_nul(name) }
        });
        WebAuthnFailure::new(hresult.cast_unsigned(), name)
    }
}

/// The window the system's prompt is owned by: the foreground one, as Win32-OpenSSH does,
/// else the console's, else the desktop. The agent has no window of its own at the time.
fn owner_window() -> HWND {
    // SAFETY: these calls take no argument and return a handle or null.
    let foreground = unsafe { GetForegroundWindow() };
    if !foreground.is_null() {
        return foreground;
    }
    // SAFETY: as above.
    let console = unsafe { GetConsoleWindow() };
    if !console.is_null() {
        return console;
    }
    // SAFETY: as above; the desktop window always exists.
    unsafe { GetDesktopWindow() }
}

/// `bytes` as the argument of a length that is a `u32`.
fn length_of(what: &str, bytes: &[u8]) -> Result<u32, WebAuthnFailure> {
    // `E_INVALIDARG`: the request cannot be made, and nothing was sent.
    u32::try_from(bytes.len()).map_err(|_| {
        WebAuthnFailure::new(
            0x8007_0057,
            Some(format!(
                "(request): expected {what} under 4 GiB | received: {} bytes",
                bytes.len()
            )),
        )
    })
}

/// The structures of one call, built from `call` and `cancellation`, which `body` gets
/// with the relying party ID as the NUL-terminated UTF-16 string the API takes. They hold
/// pointers into `call` and into this function's locals, so they live for `body` only.
fn with_request<R>(
    call: &AssertionCall,
    cancellation: &mut GUID,
    body: impl FnOnce(PCWSTR, &WEBAUTHN_CLIENT_DATA, &WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS) -> R,
) -> Result<R, WebAuthnFailure> {
    let rp_id = wide(&call.rp_id);
    let client_data = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: length_of("the data to sign", &call.client_data)?,
        // The API reads this buffer and never writes to it.
        pbClientDataJSON: call.client_data.as_ptr().cast_mut(),
        // Windows hashes the data with this algorithm; OpenSSH's middleware hashes the
        // message with SHA-256 too, so the device signs what `sshd` verifies.
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut credentials = Vec::with_capacity(1 + call.more_credential_ids.len());
    for id in std::iter::once(&call.credential_id).chain(&call.more_credential_ids) {
        credentials.push(WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: length_of("the key handle", id)?,
            pbId: id.as_ptr().cast_mut(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            // No restriction: a key handle names the device, whatever it connects through.
            dwTransports: 0,
        });
    }
    let mut pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
        credentials.iter_mut().map(std::ptr::from_mut).collect();
    let mut allowed = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: u32::try_from(pointers.len()).unwrap_or(u32::MAX),
        ppCredentials: pointers.as_mut_ptr(),
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        // Version 4 adds the allow list, and every API version of Windows reads it.
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
        dwTimeoutMilliseconds: u32::try_from(call.timeout.as_millis()).unwrap_or(u32::MAX),
        // A key made for ssh may be a USB or NFC key, or a Windows Hello one.
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: if call.user_verification {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
        } else {
            WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
        },
        pCancellationId: cancellation,
        pAllowCredentialList: &raw mut allowed,
        ..Default::default()
    };
    Ok(body(rp_id.as_ptr(), &client_data, &options))
}

/// The assertion `raw` points to, copied out.
///
/// # Safety
///
/// `raw` must point to a `WEBAUTHN_ASSERTION` whose two buffers are readable for their
/// lengths.
unsafe fn copy_assertion(raw: *const WEBAUTHN_ASSERTION) -> RawAssertion {
    // SAFETY: the caller promised a readable structure.
    let assertion = unsafe { &*raw };
    let copy = |length: u32, bytes: *mut u8| {
        if bytes.is_null() || length == 0 {
            return Vec::new();
        }
        // SAFETY: the caller promised `length` readable bytes at `bytes`.
        unsafe { std::slice::from_raw_parts(bytes, length as usize) }.to_vec()
    };
    RawAssertion {
        credential_id: copy(assertion.Credential.cbId, assertion.Credential.pbId),
        authenticator_data: copy(assertion.cbAuthenticatorData, assertion.pbAuthenticatorData),
        signature: copy(assertion.cbSignature, assertion.pbSignature),
    }
}

/// The GUID of `id`: its bytes in the layout Windows gives `GUID`.
const fn guid_of(id: &CancellationId) -> GUID {
    let b = id.0;
    GUID {
        data1: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        data2: u16::from_le_bytes([b[4], b[5]]),
        data3: u16::from_le_bytes([b[6], b[7]]),
        data4: [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]],
    }
}

/// The inverse of [`guid_of`].
const fn id_of(guid: &GUID) -> CancellationId {
    let one = guid.data1.to_le_bytes();
    let two = guid.data2.to_le_bytes();
    let three = guid.data3.to_le_bytes();
    let d = guid.data4;
    CancellationId([
        one[0], one[1], one[2], one[3], two[0], two[1], three[0], three[1], d[0], d[1], d[2], d[3],
        d[4], d[5], d[6], d[7],
    ])
}

/// A pointer for [`SystemWebAuthn`]'s function that frees an assertion.
struct AssertionGuard {
    assertion: *mut WEBAUTHN_ASSERTION,
    free: FreeAssertionFn,
}

impl Drop for AssertionGuard {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a successful `WebAuthNAuthenticatorGetAssertion`
        // and is freed once, here.
        unsafe { (self.free)(self.assertion) };
    }
}

impl WebAuthnApi for SystemWebAuthn {
    fn new_cancellation_id(&self) -> Result<CancellationId, WebAuthnFailure> {
        let mut guid = GUID { data1: 0, data2: 0, data3: 0, data4: [0; 8] };
        // SAFETY: the function writes a GUID to the pointer, which is writable.
        let result = unsafe { (self.new_cancellation_id)(&raw mut guid) };
        if result < 0 {
            return Err(self.failure(result));
        }
        Ok(id_of(&guid))
    }

    fn get_assertion(
        &self,
        call: &AssertionCall,
        cancellation: &CancellationId,
    ) -> Result<RawAssertion, WebAuthnFailure> {
        let mut guid = guid_of(cancellation);
        let window = owner_window();
        let outcome = with_request(call, &mut guid, |rp_id, client_data, options| {
            let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
            // SAFETY: every pointer is to a structure `with_request` built for this call,
            // which outlives it; the call writes only to `assertion`.
            let result = unsafe {
                (self.get_assertion)(window, rp_id, client_data, options, &raw mut assertion)
            };
            (result, assertion)
        })?;
        let (result, assertion) = outcome;
        if result < 0 {
            return Err(self.failure(result));
        }
        if assertion.is_null() {
            // A success that gave nothing: `E_UNEXPECTED`.
            return Err(WebAuthnFailure::new(0x8000_FFFF, Some("no assertion".into())));
        }
        let guard = AssertionGuard { assertion, free: self.free_assertion };
        // SAFETY: Windows gave a structure with buffers of the lengths it holds; it stays
        // allocated until `guard` drops.
        let copied = unsafe { copy_assertion(guard.assertion) };
        Ok(copied)
    }

    fn cancel(&self, cancellation: &CancellationId) {
        let guid = guid_of(cancellation);
        // SAFETY: the function reads the GUID, which is valid for the call.
        let _ = unsafe { (self.cancel)(&raw const guid) };
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        ERROR_CANCELLED, ERROR_TIMEOUT, NTE_DEVICE_NOT_FOUND, NTE_EXISTS, NTE_NOT_FOUND,
        NTE_USER_CANCELLED,
    };

    use super::super::{
        HRESULT_ERROR_CANCELLED, HRESULT_ERROR_TIMEOUT, NTE_DEVICE_NOT_FOUND as OURS_NO_DEVICE,
        NTE_EXISTS as OURS_EXISTS, NTE_NOT_FOUND as OURS_NOT_FOUND,
        NTE_USER_CANCELLED as OURS_USER_CANCELLED,
    };
    use super::*;

    fn call(user_verification: bool) -> AssertionCall {
        AssertionCall {
            more_credential_ids: Vec::new(),
            rp_id: "ssh:".into(),
            client_data: b"data an SSH client asked to sign".to_vec(),
            credential_id: b"key handle".to_vec(),
            user_verification,
            timeout: Duration::from_secs(30),
        }
    }

    /// `HRESULT_FROM_WIN32`, as `winerror.h` defines it.
    const fn from_win32(error: u32) -> u32 {
        0x8007_0000 | (error & 0xFFFF)
    }

    #[test]
    fn the_hresults_this_crate_names_are_the_ones_windows_defines() {
        assert_eq!(OURS_NO_DEVICE, NTE_DEVICE_NOT_FOUND.cast_unsigned());
        assert_eq!(OURS_NOT_FOUND, NTE_NOT_FOUND.cast_unsigned());
        assert_eq!(OURS_USER_CANCELLED, NTE_USER_CANCELLED.cast_unsigned());
        assert_eq!(OURS_EXISTS, NTE_EXISTS.cast_unsigned());
        assert_eq!(HRESULT_ERROR_CANCELLED, from_win32(ERROR_CANCELLED));
        assert_eq!(HRESULT_ERROR_TIMEOUT, from_win32(ERROR_TIMEOUT));
    }

    #[test]
    fn a_cancellation_id_and_the_guid_it_names_convert_without_loss() {
        let id = CancellationId([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        let guid = guid_of(&id);
        assert_eq!(
            (guid.data1, guid.data2, guid.data3, guid.data4),
            (0x6745_2301, 0xAB89, 0xEFCD, [0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10]),
            "(the fields of the GUID): expected the bytes in the order Windows lays them out"
        );
        assert_eq!(id_of(&guid), id, "(the id of its GUID): expected the id back");
    }

    /// The value `pointer` points to.
    ///
    /// # Safety
    ///
    /// `pointer` must point to a value that is alive for `'a`.
    unsafe fn pointee<'a, T>(pointer: *const T) -> &'a T {
        // SAFETY: the caller promised it.
        unsafe { &*pointer }
    }

    /// The `length` bytes at `bytes`.
    ///
    /// # Safety
    ///
    /// `bytes` must be readable for `length` bytes.
    unsafe fn bytes_at(bytes: *const u8, length: u32) -> Vec<u8> {
        // SAFETY: the caller promised it.
        unsafe { std::slice::from_raw_parts(bytes, length as usize) }.to_vec()
    }

    #[test]
    fn every_credential_of_a_call_is_on_the_allow_list() {
        let call = AssertionCall {
            more_credential_ids: vec![b"second".to_vec(), b"third".to_vec()],
            ..call(false)
        };
        let mut guid = guid_of(&CancellationId([7; 16]));

        let ids = with_request(&call, &mut guid, |_, _, options| {
            // SAFETY: the structures were built for this closure and live until it returns.
            let list = unsafe { pointee(options.pAllowCredentialList) };
            (0..list.cCredentials as usize)
                .map(|index| {
                    // SAFETY: as above; the list holds `cCredentials` pointers.
                    let pointer = unsafe { list.ppCredentials.add(index) };
                    // SAFETY: as above; the pointer is inside the list.
                    let pointer = unsafe { *pointer };
                    // SAFETY: as above; it points to a credential.
                    let credential = unsafe { pointee(pointer) };
                    // SAFETY: as above; the length is that of the buffer.
                    unsafe { bytes_at(credential.pbId, credential.cbId) }
                })
                .collect::<Vec<_>>()
        })
        .unwrap();

        assert_eq!(ids, [b"key handle".to_vec(), b"second".to_vec(), b"third".to_vec()]);
    }

    #[test]
    fn a_call_becomes_the_structures_of_a_get_assertion_request() {
        let call = call(false);
        let mut guid = guid_of(&CancellationId([7; 16]));
        let guid_address = &raw mut guid;

        let seen = with_request(&call, &mut guid, |rp_id, client_data, options| {
            // SAFETY: the structures were built for this closure, and every pointer in them
            // is to `call` or to a local of `with_request`, which are alive until it returns.
            let list = unsafe { pointee(options.pAllowCredentialList) };
            // SAFETY: as above: the list holds one pointer, to the credential.
            let credential_pointer = unsafe { *pointee(list.ppCredentials) };
            // SAFETY: as above.
            let credential = unsafe { pointee(credential_pointer) };
            (
                // SAFETY: as above; the relying party ID is NUL-terminated.
                unsafe { from_wide_nul(rp_id) },
                // SAFETY: as above; the length is that of the buffer.
                unsafe { bytes_at(client_data.pbClientDataJSON, client_data.cbClientDataJSON) },
                // SAFETY: as above; the algorithm name is a static NUL-terminated string.
                unsafe { from_wide_nul(client_data.pwszHashAlgId) },
                // SAFETY: as above; the type is a static NUL-terminated string.
                unsafe { from_wide_nul(credential.pwszCredentialType) },
                // SAFETY: as above; the length is that of the buffer.
                unsafe { bytes_at(credential.pbId, credential.cbId) },
                (list.cCredentials, credential.dwTransports),
                (
                    options.dwVersion,
                    options.dwTimeoutMilliseconds,
                    options.dwUserVerificationRequirement,
                    options.dwAuthenticatorAttachment,
                ),
                std::ptr::eq(options.pCancellationId, guid_address),
            )
        })
        .unwrap();

        let (rp_id, data, hash, kind, handle, (count, transports), numbers, cancels_with_ours) =
            seen;
        assert_eq!(rp_id, "ssh:", "(relying party ID): expected the key's application");
        assert_eq!(data, call.client_data, "(client data): expected the raw bytes to sign");
        assert_eq!(hash, "SHA-256", "(hash algorithm): expected SHA-256, as OpenSSH hashes");
        assert_eq!(kind, "public-key", "(credential type)");
        assert_eq!(handle, call.credential_id, "(allowed credential): expected the key handle");
        assert_eq!((count, transports), (1, 0), "(allow list): expected one, any transport");
        assert_eq!(
            numbers,
            (
                WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_4,
                30_000,
                WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED,
                WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY
            ),
            "(options): expected version 4, the timeout in ms, verification discouraged, any \
             attachment"
        );
        assert!(cancels_with_ours, "(cancellation id): expected the request's own");
    }

    #[test]
    fn a_key_that_requires_verification_asks_windows_to_require_it() {
        let call = call(true);
        let mut guid = guid_of(&CancellationId([1; 16]));
        let requirement =
            with_request(&call, &mut guid, |_, _, options| options.dwUserVerificationRequirement)
                .unwrap();
        assert_eq!(
            requirement, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            "(verification for a verify-required key): expected required"
        );
    }

    #[test]
    fn a_timeout_too_long_for_the_api_is_the_longest_it_takes() {
        let mut long = call(false);
        long.timeout = Duration::from_secs(u64::from(u32::MAX));
        let mut guid = guid_of(&CancellationId([1; 16]));
        let milliseconds =
            with_request(&long, &mut guid, |_, _, options| options.dwTimeoutMilliseconds).unwrap();
        assert_eq!(milliseconds, u32::MAX, "(timeout): expected the longest the API takes");
    }

    #[test]
    fn an_assertion_windows_returns_is_copied_out_whole() {
        let mut data = *b"authenticator data";
        let mut signature = [9u8; 64];
        let assertion = WEBAUTHN_ASSERTION {
            cbAuthenticatorData: data.len() as u32,
            pbAuthenticatorData: data.as_mut_ptr(),
            cbSignature: signature.len() as u32,
            pbSignature: signature.as_mut_ptr(),
            ..Default::default()
        };
        // SAFETY: the structure holds two buffers, readable for their lengths.
        let copied = unsafe { copy_assertion(&raw const assertion) };
        assert_eq!(copied.authenticator_data, data);
        assert_eq!(copied.signature, signature);

        // A signature a device leaves out reads as empty, not as a read through null.
        let without = WEBAUTHN_ASSERTION { cbSignature: 64, ..Default::default() };
        // SAFETY: a null buffer is never read.
        let copied = unsafe { copy_assertion(&raw const without) };
        assert!(copied.signature.is_empty(), "(null signature): expected empty");
    }

    #[test]
    fn the_system_service_loads_and_names_its_errors_without_showing_a_prompt() {
        let service = SystemWebAuthn::load()
            .unwrap_or_else(|reason| panic!("(webauthn.dll): expected it to load | {reason}"));
        assert!(
            service.api_version() >= 1,
            "(WebAuthn API version): expected 1 or more | received: {}",
            service.api_version()
        );
        let failure = service.failure(NTE_DEVICE_NOT_FOUND);
        assert_eq!(
            failure.name.as_deref(),
            Some("NotAllowedError"),
            "(name Windows gives NTE_DEVICE_NOT_FOUND): expected NotAllowedError | received: \
             {failure}"
        );
        let id = service.new_cancellation_id().unwrap();
        let another = service.new_cancellation_id().unwrap();
        assert_ne!(id, another, "(cancellation ids): expected each request its own");
        // Nothing is in flight under it, and nothing happens.
        service.cancel(&id);
    }

    /// Asks the real service for an assertion with no key to answer, and cancels it from
    /// another thread: checks the structures and the cancellation reach Windows intact. It
    /// opens the system's security key prompt for about two seconds, so it is for a person
    /// to run:
    ///
    /// `cargo test -p chaveiro-platform --lib -- --ignored a_request_windows_cannot_answer`
    #[test]
    #[ignore = "opens the Windows security key prompt; run by hand"]
    fn a_request_windows_cannot_answer_ends_when_it_is_cancelled() {
        let service = std::sync::Arc::new(
            SystemWebAuthn::load()
                .unwrap_or_else(|reason| panic!("(webauthn.dll): expected it to load | {reason}")),
        );
        let id = service.new_cancellation_id().unwrap();
        let canceller = {
            let service = std::sync::Arc::clone(&service);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(2));
                service.cancel(&id);
            })
        };
        let mut request = call(false);
        request.timeout = Duration::from_secs(30);
        let started = std::time::Instant::now();
        let failure = service.get_assertion(&request, &id).unwrap_err();
        canceller.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "(cancelled request): expected it to end soon after the cancel | received: {:?}",
            started.elapsed()
        );
        assert_ne!(
            failure.hresult, 0x8007_0057,
            "(cancelled request): expected Windows to accept the request | received: {failure}"
        );
    }
}
