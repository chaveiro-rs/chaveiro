// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: reading the policies back, and the library search path.

#![allow(unsafe_code)]

use std::io;

use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, SetProcessMitigationPolicy,
};

use crate::memory::MeasureOutcome;
use crate::win32::last_error;

/// The `Flags` word of this process's `query` policy. Every policy structure chaveiro reads
/// is a single 32-bit word.
pub(super) fn policy_flags(query: i32) -> io::Result<u32> {
    let mut flags = 0_u32;
    // SAFETY: the pseudo handle of the current process is always valid.
    let this = unsafe { GetCurrentProcess() };
    // SAFETY: `flags` is writable for the four bytes given.
    let ok = unsafe {
        GetProcessMitigationPolicy(this, query, (&raw mut flags).cast(), size_of::<u32>())
    };
    if ok == 0 {
        return Err(last_error(&format!("GetProcessMitigationPolicy({query})")));
    }
    Ok(flags)
}

/// `ProcessStrictHandleCheckPolicy`'s `HandleExceptionsPermanentlyEnabled`: without it the
/// raise-on-invalid-handle bit could be turned off again.
const STRICT_HANDLE_CHECK_PERMANENT: u32 = 1 << 1;

/// Sets `flag` in this process's `query` policy at run time, keeping the bits already set.
pub(super) fn turn_on(query: i32, flag: u32) -> io::Result<()> {
    let mut flags = policy_flags(query)? | flag;
    if query == super::STRICT_HANDLE_CHECK {
        flags |= STRICT_HANDLE_CHECK_PERMANENT;
    }
    // SAFETY: `flags` is readable for the four bytes given; every structure chaveiro sets is
    // a single 32-bit word.
    let ok =
        unsafe { SetProcessMitigationPolicy(query, (&raw const flags).cast(), size_of::<u32>()) };
    if ok == 0 {
        return Err(last_error(&format!("SetProcessMitigationPolicy({query}, {flags:#x})")));
    }
    Ok(())
}

pub(super) fn restrict_library_search() -> MeasureOutcome {
    // SAFETY: a plain flag value.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return MeasureOutcome::Failed(last_error("SetDefaultDllDirectories(SYSTEM32)"));
    }
    MeasureOutcome::Applied
}

#[cfg(test)]
mod tests;
