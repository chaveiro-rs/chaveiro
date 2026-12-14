// SPDX-License-Identifier: GPL-3.0-or-later

//! Tests only: every open handle of the system, from
//! `NtQuerySystemInformation(SystemExtendedHandleInformation)`.

#![allow(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "built for tests only, where a panic is the failure report"
)]

use std::ffi::c_void;

/// `SystemExtendedHandleInformation`, and the status that asks for a larger buffer.
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// One entry of `SYSTEM_HANDLE_INFORMATION_EX`, as `ntdll` lays it out.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct HandleEntry {
    /// The kernel object's address; null when the kernel hides it from this caller.
    pub(crate) object: *mut c_void,
    pub(crate) process_id: usize,
    pub(crate) value: usize,
    pub(crate) granted_access: u32,
    _creator_back_trace_index: u16,
    pub(crate) object_type_index: u16,
    _attributes: u32,
    _reserved: u32,
}

/// Every open handle of the system.
pub(crate) fn system_handles() -> Vec<HandleEntry> {
    let mut buffer = vec![0_u64; 1 << 20];
    loop {
        let length = u32::try_from(buffer.len() * 8).unwrap();
        let mut returned = 0_u32;
        // SAFETY: `buffer` is writable for `length` bytes and aligned for the structure.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                length,
                &raw mut returned,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            buffer = vec![0_u64; buffer.len() * 2];
            continue;
        }
        assert!(
            status >= 0,
            "(NtQuerySystemInformation): expected success | received: {status:#x}"
        );
        // The count, a reserved word, then the entries.
        let count = usize::try_from(buffer[0]).unwrap();
        let first = buffer[2..].as_ptr().cast::<HandleEntry>();
        // SAFETY: the system wrote `count` entries after the two header words.
        let entries = unsafe { std::slice::from_raw_parts(first, count) };
        return entries.to_vec();
    }
}

/// Whether `value` is an open handle of this process. Unlike asking the handle itself, it
/// never uses a value that is not open, which strict handle checks punish.
pub(crate) fn is_open_in_this_process(value: usize) -> bool {
    let own = std::process::id() as usize;
    system_handles().iter().any(|entry| entry.process_id == own && entry.value == value)
}

#[cfg(test)]
mod tests {
    use std::os::windows::io::AsRawHandle;

    use super::*;

    #[test]
    fn this_process_finds_its_own_open_handle_and_not_a_closed_one() {
        let file = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let value = file.as_raw_handle().addr();
        assert!(is_open_in_this_process(value), "(handle {value:#x} while open)");
        drop(file);
        // A value no handle has: handle values are multiples of four.
        assert!(!is_open_in_this_process(0x3), "(value 0x3): expected no handle");
    }
}
