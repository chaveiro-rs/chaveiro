// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows helpers the pipe, memory and credential modules share: wide strings, error
//! messages, local-heap buffers and the SID of the current user.

#![allow(unsafe_code)]

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, HMODULE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation,
    PSECURITY_DESCRIPTOR, PSID, SetKernelObjectSecurity, TOKEN_ACCESS_MASK, TOKEN_QUERY,
    TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::Zeroizing;

/// `text` as a NUL-terminated UTF-16 string. A path keeps units that are not valid text,
/// which a file name may hold. The vector has its room from the start, because one that
/// grows leaves what it held in freed memory, and the text may be a PIN.
pub(crate) fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    let text = text.as_ref();
    // No text has more UTF-16 units than it has bytes.
    let mut units = Vec::with_capacity(text.len() + 1);
    units.extend(text.encode_wide());
    units.push(0);
    units
}

/// A system call that failed, with the code the system gave. An `io::Error` that names the
/// call has no code of its own: [`system_code`] finds it here.
#[derive(Debug)]
struct FailedCall {
    call: String,
    error: io::Error,
}

impl fmt::Display for FailedCall {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "({}): expected success | received: {}", self.call, self.error)
    }
}

impl std::error::Error for FailedCall {}

/// The last OS error, prefixed with the call that failed.
pub(crate) fn last_error(call: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), FailedCall { call: call.to_owned(), error })
}

/// The system's code for `error`, whether it is a plain system error or one of
/// [`last_error`].
pub(crate) fn system_code(error: &io::Error) -> Option<i32> {
    error.raw_os_error().or_else(|| {
        error.get_ref()?.downcast_ref::<FailedCall>().and_then(|call| call.error.raw_os_error())
    })
}

/// A buffer from the system's local heap, freed on drop.
pub(crate) struct LocalAllocation(pub(crate) *mut core::ffi::c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: the pointer came from a system call documented to allocate with
        // `LocalAlloc`, and is freed exactly once.
        unsafe { LocalFree(self.0) };
    }
}

/// Reads a NUL-terminated UTF-16 string the system returned.
///
/// # Safety
///
/// `text` must point to a readable, NUL-terminated UTF-16 string.
pub(crate) unsafe fn from_wide_nul(text: *const u16) -> String {
    let mut length = 0;
    loop {
        // SAFETY: the caller promised a NUL-terminated string and the loop stops at the
        // NUL, so the offset stays inside it.
        let unit = unsafe { text.add(length) };
        // SAFETY: `unit` points at a code unit of that string or at its NUL.
        if unsafe { *unit } == 0 {
            break;
        }
        length += 1;
    }
    // SAFETY: `length` code units before the NUL were just read from this string.
    let units = unsafe { std::slice::from_raw_parts(text, length) };
    String::from_utf16_lossy(units)
}

/// Loads the library `name` from System32 and nowhere else, so that no copy beside the
/// program or in the working directory loads. It stays loaded for the life of the process.
///
/// `name` is a bare file or API set name: a path would be loaded as written.
pub(crate) fn load_system_library(name: &'static str) -> io::Result<HMODULE> {
    let name = wide(name);
    // SAFETY: `name` is NUL-terminated and outlives the call; the search is limited to
    // System32 (API set names resolve before any search).
    let module =
        unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(module)
}

/// The export `$name` of the loaded library `$module` as a function of type `$type`, or the
/// name as the error when the library has no such export. The caller takes `$type` from the
/// header that declares the export.
macro_rules! export {
    ($module:expr, $name:literal, $type:ty) => {{
        // SAFETY: `$module` is a loaded library and the name is a NUL-terminated ANSI
        // string.
        let found = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetProcAddress(
                $module,
                concat!($name, "\0").as_ptr(),
            )
        };
        match found {
            // SAFETY: the header declares this export with the signature of `$type`; both
            // are `extern "system"` function pointers of the same size.
            Some(found) => Ok(unsafe {
                std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(found)
            }),
            None => Err($name),
        }
    }};
}
pub(crate) use export;

/// The token of this process, open for `access`.
pub(crate) fn own_process_token(access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess has no preconditions and returns a pseudo handle.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo handle is always valid and `token` is a writable handle slot.
    if unsafe { OpenProcessToken(process, access, &raw mut token) } == 0 {
        return Err(last_error("OpenProcessToken"));
    }
    // SAFETY: the call succeeded, so `token` is an open handle this code owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(token) })
}

/// Text from a console read, `units`, after the first half of a character that the read
/// before left in `high_surrogate`. A first half at the end goes there in turn, for the read
/// that brings the second. What is returned is wiped on drop.
pub(crate) fn whole_console_units(
    high_surrogate: &mut Option<u16>,
    units: &[u16],
) -> Zeroizing<Vec<u16>> {
    let mut whole = Zeroizing::new(Vec::with_capacity(units.len() + 1));
    whole.extend(high_surrogate.take());
    whole.extend_from_slice(units);
    *high_surrogate = whole.pop_if(|last| (0xD800..0xDC00).contains(last));
    whole
}

/// The user this process runs as: the `TOKEN_USER` structure with the SID it points into.
pub(crate) struct CurrentUser {
    // u64 elements give the alignment `TOKEN_USER` needs. 128 bytes hold the structure
    // and the largest possible SID (68 bytes).
    //
    // On the heap, because the structure points into itself: its `User.Sid` is the
    // address of the SID a few bytes further on. A buffer held in place would move with
    // the value, on the return from `query` already, and leave that pointer behind.
    buffer: Box<[u64; 16]>,
}

impl CurrentUser {
    pub(crate) fn query() -> io::Result<Self> {
        let token = own_process_token(TOKEN_QUERY)?;
        let mut user = Self { buffer: Box::new([0; 16]) };
        let mut written = 0_u32;
        // SAFETY: the buffer is writable for the length passed and aligned for TOKEN_USER.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.buffer.as_mut_ptr().cast(),
                size_of_val(&*user.buffer) as u32,
                &raw mut written,
            )
        };
        if ok == 0 {
            return Err(last_error("GetTokenInformation(TokenUser)"));
        }
        Ok(user)
    }

    pub(crate) fn sid(&self) -> PSID {
        // SAFETY: `query` filled the buffer with a TOKEN_USER, for which it is aligned.
        unsafe { (*self.buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// The SID in its `S-1-5-21-...` form.
    pub(crate) fn sid_string(&self) -> io::Result<String> {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the SID is valid while `self` lives, and `text` is a writable slot.
        if unsafe { ConvertSidToStringSidW(self.sid(), &raw mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let _free = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string it allocated.
        Ok(unsafe { from_wide_nul(text) })
    }
}

/// A security descriptor the system parsed from SDDL, freed on drop.
pub(crate) struct SecurityDescriptor(LocalAllocation);

impl SecurityDescriptor {
    pub(crate) fn from_sddl(sddl: &str) -> io::Result<Self> {
        let sddl = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `sddl` is NUL-terminated and `descriptor` is a writable slot.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &raw mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("ConvertStringSecurityDescriptorToSecurityDescriptorW"));
        }
        Ok(Self(LocalAllocation(descriptor)))
    }

    /// The descriptor itself, valid while `self` lives.
    pub(crate) fn as_raw(&self) -> PSECURITY_DESCRIPTOR {
        self.0.0
    }

    /// The access list inside the descriptor, valid while `self` lives.
    pub(crate) fn dacl(&self) -> io::Result<*mut ACL> {
        let (mut present, mut defaulted) = (0, 0);
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: the descriptor is valid and every output is a writable slot.
        let ok = unsafe {
            GetSecurityDescriptorDacl(self.0.0, &raw mut present, &raw mut dacl, &raw mut defaulted)
        };
        if ok == 0 {
            return Err(last_error("GetSecurityDescriptorDacl"));
        }
        if present == 0 || dacl.is_null() {
            return Err(io::Error::other(
                "(security descriptor): expected an access list | received: none",
            ));
        }
        Ok(dacl)
    }

    /// Replaces the access list of `object`, which must be open with WRITE_DAC.
    pub(crate) fn apply(&self, what: &str, object: HANDLE) -> io::Result<()> {
        // SAFETY: `object` is open with WRITE_DAC and the descriptor is valid.
        if unsafe { SetKernelObjectSecurity(object, DACL_SECURITY_INFORMATION, self.0.0) } == 0 {
            return Err(last_error(&format!("SetKernelObjectSecurity({what})")));
        }
        Ok(())
    }
}

/// Puts `text` in the input buffer of the console `input` as key presses, as someone
/// typing would. For tests that read a console.
#[cfg(test)]
pub(crate) fn type_on_console(input: &std::fs::File, text: &str) {
    use windows_sys::Win32::System::Console::{
        INPUT_RECORD, INPUT_RECORD_0, KEY_EVENT, KEY_EVENT_RECORD, KEY_EVENT_RECORD_0,
        WriteConsoleInputW,
    };

    let records: Vec<INPUT_RECORD> = text
        .encode_utf16()
        .flat_map(|unit| {
            [1, 0].map(|down| INPUT_RECORD {
                EventType: u16::try_from(KEY_EVENT).unwrap(),
                Event: INPUT_RECORD_0 {
                    KeyEvent: KEY_EVENT_RECORD {
                        bKeyDown: down,
                        wRepeatCount: 1,
                        // Enter needs its key code for the console to end the line.
                        wVirtualKeyCode: if unit == 13 { 0x0D } else { 0 },
                        wVirtualScanCode: 0,
                        uChar: KEY_EVENT_RECORD_0 { UnicodeChar: unit },
                        dwControlKeyState: 0,
                    },
                },
            })
        })
        .collect();
    let mut written = 0_u32;
    // SAFETY: `records` holds the count passed, and `written` is writable.
    let ok = unsafe {
        WriteConsoleInputW(
            input.as_raw_handle(),
            records.as_ptr(),
            u32::try_from(records.len()).unwrap(),
            &raw mut written,
        )
    };
    assert_ne!(ok, 0, "(WriteConsoleInputW): received: {}", io::Error::last_os_error());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_sid_is_an_account_sid() {
        let sid = CurrentUser::query().unwrap().sid_string().unwrap();
        assert!(sid.starts_with("S-1-"), "(sid): expected S-1-... | received: {sid}");
    }

    #[test]
    fn current_user_sid_survives_the_value_moving() {
        let user = CurrentUser::query().unwrap();
        let expected = user.sid_string().unwrap();
        // Moved to the heap and on into a vector, with the first place overwritten: the
        // SID pointer must follow, not stay behind in memory that now holds something else.
        let moved = Box::new(user);
        let mut held = vec![*moved];
        held.reserve(64);
        let sid = held[0].sid();
        let buffer = held[0].buffer.as_ptr_range();
        assert!(
            buffer.contains(&sid.cast_const().cast()),
            "(SID pointer): expected it inside the buffer {buffer:?} | received: {sid:?}"
        );
        assert_eq!(held[0].sid_string().unwrap(), expected);
    }

    #[test]
    fn an_error_that_names_its_call_keeps_the_system_code() {
        // SAFETY: closes no handle: null is never one, and the call says so.
        let closed = unsafe { windows_sys::Win32::Foundation::CloseHandle(ptr::null_mut()) };
        let error = last_error("CloseHandle");
        assert_eq!(closed, 0, "(CloseHandle of null): expected a failure");
        let plain = io::Error::from_raw_os_error(6);
        assert_eq!(system_code(&error), Some(6), "(invalid handle): received {error:?}");
        assert_eq!(system_code(&plain), Some(6), "(plain system error)");
        assert_eq!(system_code(&io::Error::other("no code")), None, "(no system error)");
        assert_eq!(
            error.to_string(),
            format!("(CloseHandle): expected success | received: {plain}")
        );
        assert_eq!(error.kind(), plain.kind());
    }

    #[test]
    fn the_own_token_opens_for_what_is_asked() {
        let token = own_process_token(TOKEN_QUERY);
        assert!(token.is_ok(), "(TOKEN_QUERY): expected the token | received: {token:?}");
    }

    #[test]
    fn half_a_character_waits_for_the_next_console_read() {
        // U+1F511, a key, is two UTF-16 units.
        let mut half = None;
        assert_eq!(*whole_console_units(&mut half, &[0x6B, 0xD83D]), [0x6B]);
        assert_eq!(half, Some(0xD83D), "(first half): expected it carried over");
        assert_eq!(*whole_console_units(&mut half, &[0xDD11, 0x0A]), [0xD83D, 0xDD11, 0x0A]);
        assert_eq!(half, None, "(second half): expected nothing left");
        assert!(whole_console_units(&mut half, &[]).is_empty());
    }

    #[test]
    fn a_system_library_gives_its_exports_and_names_a_missing_one() {
        type ProcessId = unsafe extern "system" fn() -> u32;
        let module = load_system_library("kernel32.dll").unwrap();
        let process_id = export!(module, "GetCurrentProcessId", ProcessId).unwrap();
        // SAFETY: the function takes no argument and returns a number.
        assert_eq!(unsafe { process_id() }, std::process::id());
        let missing = export!(module, "ChaveiroNoSuchExport", ProcessId);
        assert_eq!(missing.err(), Some("ChaveiroNoSuchExport"));
    }

    #[test]
    fn a_library_that_is_not_in_system32_is_not_loaded() {
        let loaded = load_system_library("chaveiro-no-such-library.dll");
        assert!(loaded.is_err(), "(load): expected a refusal | received: {loaded:?}");
    }

    /// Regression: the vector grew while the text went in, and left parts of a PIN behind.
    #[test]
    fn a_wide_string_never_grows_while_it_is_made() {
        for text in ["7".repeat(100), "\u{f1}".repeat(100), "\u{1f511}".repeat(100)] {
            let room = text.len() + 1;
            let received = wide(&text).capacity();
            assert_eq!(received, room, "(capacity for {} bytes of text)", text.len());
        }
    }

    #[test]
    fn wide_strings_end_in_nul_and_read_back() {
        let text = wide("ab");
        assert_eq!(text, [97, 98, 0]);
        // SAFETY: `text` is NUL-terminated and lives across the call.
        assert_eq!(unsafe { from_wide_nul(text.as_ptr()) }, "ab");
    }
}
