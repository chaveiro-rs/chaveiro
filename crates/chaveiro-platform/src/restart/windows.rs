// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: the two processes of a restart. See [`super`].

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType};
use windows_sys::Win32::System::Threading::{
    DETACHED_PROCESS, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};

use super::{Restart, STARTED_SIGNAL_OPTION, StartedSignal};
use crate::memory::{MeasureOutcome, restrict_process_and_threads, restricted_descriptor};
use crate::process::windows::{CreatedProcess, create_process, duplicate_inheritable};
use crate::process::{ChildRequest, ChildStdio};
use crate::win32::last_error;

/// What the first process keeps of the second: it can wait for it and read its status,
/// which is no more than the restricted list grants every program of the user.
const KEPT_ACCESS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;

pub(super) fn restart_detached(arguments: Vec<OsString>) -> Restart {
    let launched = std::env::current_exe().and_then(|program| {
        // The streams the launcher gave, as the agent had them before restarts: a startup
        // error still reaches a file the launcher redirected standard error to.
        let request = ChildRequest::new(program)
            .args(arguments)
            .stdin(ChildStdio::inherit())
            .stdout(ChildStdio::inherit())
            .stderr(ChildStdio::inherit());
        launch(request, |request, value| request.args([STARTED_SIGNAL_OPTION, &value.to_string()]))
    });
    match launched {
        Ok(Launched { code, .. }) => Restart::Exit { code },
        Err(error) => Restart::CarryOn {
            started: StartedSignal::none(),
            outcome: MeasureOutcome::Failed(error),
        },
    }
}

/// How a launch ended, for the first process.
#[derive(Debug)]
pub(crate) struct Launched {
    /// The status to exit with.
    pub(crate) code: i32,
    /// From the return of `CreateProcess` to the close of the handles it returned.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "the tests measure it; the agent's first process only exits")
    )]
    pub(crate) full_access_held: Duration,
}

/// Starts `request`, with the value of the started signal's pipe handed to it by
/// `with_signal`, as the second process of a restart, then waits for it to serve or end.
///
/// The error is one from before the child exists; from then on a failure is the child's
/// to report, and this returns how it ended.
pub(crate) fn launch(
    request: ChildRequest,
    with_signal: impl FnOnce(ChildRequest, usize) -> ChildRequest,
) -> io::Result<Launched> {
    let descriptor = restricted_descriptor()?;
    // Best effort: without it, a program of the user could open this process and copy the
    // full handle out of it during the window, as it can through the launcher's handle.
    let _ = restrict_process_and_threads(&descriptor);
    let (mut reader, writer) = io::pipe()?;
    let signal = duplicate_inheritable(writer.as_raw_handle())?;
    drop(writer);
    let request = with_signal(request, signal.as_raw_handle().addr());
    let created =
        create_process(&request, Some(&descriptor), DETACHED_PROCESS, &[signal.as_raw_handle()])?;
    let opened = Instant::now();
    let kept = keep_wait_access(&created);
    // Both full-access handles close here: the thread first, then the process.
    drop(created);
    let full_access_held = opened.elapsed();
    // The child holds the only writer now: the read ends with its byte or its exit.
    drop(signal);
    drop(request);

    let mut byte = [0_u8; 1];
    if matches!(reader.read(&mut byte), Ok(1)) {
        return Ok(Launched { code: 0, full_access_held });
    }
    let code = match kept {
        Ok(process) => exit_code_of(&process).unwrap_or(1),
        // Nothing to wait with: the child ended without saying it served.
        Err(_) => 1,
    };
    Ok(Launched { code, full_access_held })
}

/// A handle to the child that can only wait for it and read its status.
fn keep_wait_access(created: &CreatedProcess) -> io::Result<OwnedHandle> {
    // SAFETY: the pseudo handle of the current process is always valid.
    let this = unsafe { GetCurrentProcess() };
    let mut kept: HANDLE = ptr::null_mut();
    // SAFETY: `created.process` is open; `kept` is a writable slot.
    let ok = unsafe {
        DuplicateHandle(
            this,
            created.process.as_raw_handle(),
            this,
            &raw mut kept,
            KEPT_ACCESS,
            0,
            0,
        )
    };
    if ok == 0 {
        return Err(last_error("DuplicateHandle(SYNCHRONIZE | QUERY_LIMITED)"));
    }
    // SAFETY: the call succeeded, so `kept` is open and this code owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(kept) })
}

/// Waits for `process` to end and returns its exit status, as the system reports it.
fn exit_code_of(process: &OwnedHandle) -> io::Result<i32> {
    // SAFETY: the handle is open with SYNCHRONIZE.
    if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
        return Err(last_error("WaitForSingleObject"));
    }
    let mut code = 0_u32;
    // SAFETY: the handle is open with PROCESS_QUERY_LIMITED_INFORMATION; `code` is writable.
    if unsafe { GetExitCodeProcess(process.as_raw_handle(), &raw mut code) } == 0 {
        return Err(last_error("GetExitCodeProcess"));
    }
    // A status such as 0xC0000005 reads back the same from `process::exit`.
    Ok(i32::from_ne_bytes(code.to_ne_bytes()))
}

/// The started signal's pipe, from the handle value the first process passed: `None` when
/// the value names no pipe of this process. The handle stops being inheritable at once, so
/// no program the agent starts holds the pipe open after the agent closed it.
pub(super) fn inherited_pipe(value: u64) -> Option<File> {
    let handle: HANDLE = ptr::with_exposed_provenance_mut(usize::try_from(value).ok()?);
    if handle.is_null() {
        return None;
    }
    // SAFETY: `GetFileType` reads the type of whatever the value names, and fails for a
    // value that is no handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return None;
    }
    // SAFETY: the handle is open, as `GetFileType` showed; a failure is harmless.
    unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    // SAFETY: the first process gave this process the handle for it alone; it is closed
    // once, when the returned file is dropped.
    Some(File::from(unsafe { OwnedHandle::from_raw_handle(handle) }))
}

#[cfg(test)]
mod tests;
