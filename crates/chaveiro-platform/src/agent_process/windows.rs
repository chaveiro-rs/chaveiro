// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: a process handle with `PROCESS_TERMINATE | SYNCHRONIZE`, `TerminateProcess`,
//! and the user's processes as the terminal services list them.

#![allow(unsafe_code)]

use std::fs;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr;
use std::time::Duration;

use chaveiro_peercred::ProcessInfo;
use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Security::{EqualSid, PSID};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_PROCESS_INFOW, WTSEnumerateProcessesW, WTSFreeMemory,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};

use super::{Ending, still_running};
use crate::win32::{CurrentUser, from_wide_nul, last_error};

/// The exit status a terminated agent reports, as `taskkill /F` gives.
const TERMINATED_EXIT_STATUS: u32 = 1;

/// A process opened for ending it and waiting for it, and for nothing else.
#[derive(Debug)]
pub(super) struct ProcessHandle(OwnedHandle);

impl ProcessHandle {
    pub(super) fn open(process_id: u32) -> io::Result<Self> {
        // SAFETY: OpenProcess takes plain values and returns null on failure.
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, process_id) };
        if handle.is_null() {
            return Err(last_error(&format!(
                "OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, {process_id})"
            )));
        }
        // SAFETY: OpenProcess returned a new handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(handle) }))
    }

    pub(super) fn wait_for_exit(&self, timeout: Duration) -> io::Result<bool> {
        let milliseconds = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: the handle is open with SYNCHRONIZE.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), milliseconds) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(last_error("WaitForSingleObject(process)")),
        }
    }
}

pub(super) fn end(handle: &ProcessHandle, process_id: u32, wait: Duration) -> io::Result<Ending> {
    if handle.wait_for_exit(Duration::ZERO)? {
        return Ok(Ending::AlreadyExited);
    }
    // SAFETY: the handle is open with PROCESS_TERMINATE.
    if unsafe { TerminateProcess(handle.0.as_raw_handle(), TERMINATED_EXIT_STATUS) } == 0 {
        // A process that exits on its own between the check and the call fails it.
        if handle.wait_for_exit(Duration::ZERO)? {
            return Ok(Ending::AlreadyExited);
        }
        return Err(last_error(&format!("TerminateProcess({process_id})")));
    }
    if handle.wait_for_exit(wait)? {
        Ok(Ending::Terminated)
    } else {
        Err(still_running(process_id, "TerminateProcess", wait))
    }
}

pub(super) fn running_from(executable: &Path) -> io::Result<Vec<(u32, ProcessHandle)>> {
    let expected = fs::canonicalize(executable).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "(program {}): expected a file to compare processes with | received: {error}",
                executable.display()
            ),
        )
    })?;
    let file_name = expected.file_name().map(|name| name.to_string_lossy().into_owned());
    let user = CurrentUser::query()?;

    let mut found = Vec::new();
    for (process_id, name) in processes_of(&user)? {
        if file_name.as_deref().is_none_or(|file_name| !name.eq_ignore_ascii_case(file_name)) {
            continue;
        }
        // Opened first: while the handle is open the id cannot pass to another process,
        // so what is read next by id describes this one. One that cannot be opened is not
        // one this user can end anyway.
        let Ok(handle) = ProcessHandle::open(process_id) else { continue };
        let program = ProcessInfo::of(process_id).ok().and_then(|info| info.executable);
        let same_program = program
            .and_then(|program| fs::canonicalize(program).ok())
            .is_some_and(|program| program == expected);
        if same_program {
            found.push((process_id, handle));
        }
    }
    // The owner came from a list made before the processes were opened. A second list,
    // made while they are held, settles that each is still the user's: the ids cannot
    // have changed hands since they were opened.
    let still_ours = processes_of(&user)?;
    found.retain(|(process_id, _)| still_ours.iter().any(|(id, _)| id == process_id));
    Ok(found)
}

/// The id and file name of every process of `user`, as the terminal services list them:
/// each with the account of its token, read by the system, without opening the process.
fn processes_of(user: &CurrentUser) -> io::Result<Vec<(u32, String)>> {
    listed_processes(|sid| {
        // SAFETY: both SIDs are valid: one in the list, one inside `user`.
        !sid.is_null() && unsafe { EqualSid(sid, user.sid()) } != 0
    })
}

/// The file name of the program of `process_id`: of the process itself where it can be
/// opened, else from the list of the terminal services, which names every process.
pub(super) fn program_name_of(process_id: u32) -> Option<String> {
    ProcessInfo::of(process_id).map(|info| info.name).ok().or_else(|| {
        let listed = listed_processes(|_| true).ok()?;
        listed.into_iter().find(|(id, _)| *id == process_id).map(|(_, name)| name)
    })
}

/// The id and file name of every process whose account `wanted` takes. The account is null
/// for a process whose token the caller may not read.
fn listed_processes(wanted: impl Fn(PSID) -> bool) -> io::Result<Vec<(u32, String)>> {
    let mut list: *mut WTS_PROCESS_INFOW = ptr::null_mut();
    let mut count = 0_u32;
    // SAFETY: both outputs are writable slots; the current server needs no handle.
    let ok = unsafe {
        WTSEnumerateProcessesW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &raw mut list, &raw mut count)
    };
    if ok == 0 {
        return Err(last_error("WTSEnumerateProcessesW"));
    }
    let _free = WtsMemory(list.cast());
    let length = usize::try_from(count).unwrap_or(0);
    // SAFETY: the call succeeded, so `list` holds `count` entries until it is freed.
    let entries = unsafe { std::slice::from_raw_parts(list, length) };
    Ok(entries
        .iter()
        .filter(|entry| !entry.pProcessName.is_null() && wanted(entry.pUserSid))
        // SAFETY: the name is a NUL-terminated string inside the list.
        .map(|entry| (entry.ProcessId, unsafe { from_wide_nul(entry.pProcessName) }))
        .collect())
}

/// A buffer the terminal services allocated, freed on drop.
struct WtsMemory(*mut core::ffi::c_void);

impl Drop for WtsMemory {
    fn drop(&mut self) {
        // SAFETY: the pointer came from WTSEnumerateProcessesW and is freed exactly once.
        unsafe { WTSFreeMemory(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_listed_among_the_users_processes() {
        let user = CurrentUser::query().unwrap();
        let listed = processes_of(&user).unwrap();
        assert!(
            listed.iter().any(|(id, _)| *id == std::process::id()),
            "(processes of the current user): expected pid {} | received: {} others",
            std::process::id(),
            listed.len()
        );
    }

    #[test]
    fn a_program_is_named_even_when_its_process_cannot_be_opened() {
        let own = program_name_of(std::process::id()).unwrap();
        let expected = std::env::current_exe().unwrap();
        let expected = expected.file_name().unwrap().to_string_lossy();
        assert_eq!(own, expected, "(own program name)");
        // Process 4 is the system's own, which no program of a user opens.
        let system = program_name_of(4);
        assert!(
            system.as_deref().is_some_and(|name| !name.is_empty()),
            "(program of PID 4): expected a name | received: {system:?}"
        );
        assert_eq!(program_name_of(u32::MAX - 3), None);
    }

    #[test]
    fn a_process_that_does_not_exist_cannot_be_opened() {
        let error = ProcessHandle::open(u32::MAX - 3).unwrap_err();
        assert!(
            error.to_string().starts_with("(OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, "),
            "received: {error}"
        );
    }
}
