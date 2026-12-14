// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: the two processes of a restart. See [`super`].
//!
//! What goes over the pipe, once the first process has checked who connected: the first
//! sends four bytes, little-endian, saying how restricting its own access list went (0
//! for done, otherwise the system's error code, or [`NO_ERROR_CODE`] for an error without
//! one); the second sends [`SERVES`] once it serves.

#![allow(unsafe_code)]

use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DuplicateHandle, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile,
    SECURITY_IDENTIFICATION, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, DETACHED_PROCESS, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, TerminateProcess,
    WaitForMultipleObjects, WaitForSingleObject,
};

use super::{Restart, STARTED_SIGNAL_OPTION, SignalName, StartedSignal};
use crate::ipc::windows::ensure_owned_by_current_user;
use crate::memory::{MeasureOutcome, restrict_process_and_threads, restricted_descriptor};
use crate::mitigation::Policies;
use crate::process::windows::{CreatedProcess, create_process};
use crate::process::{ChildRequest, ChildStdio};
use crate::win32::{CurrentUser, SecurityDescriptor, last_error, wide};

/// What the first process keeps of the second: it can wait for it and read its status,
/// which is no more than the restricted list grants every program of the user.
const KEPT_ACCESS: u32 = PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION;

/// The byte the second process sends once it serves.
pub(super) const SERVES: u8 = 1;

/// The restriction status for an error the system gave no code for.
const NO_ERROR_CODE: u32 = u32::MAX;

/// How long the second process waits for the pipe while another client holds it: the
/// first process lets go of a client that is not the second process at once.
const CONNECT_WAIT: Duration = Duration::from_secs(10);

pub(super) fn restart_detached(arguments: Vec<OsString>) -> Restart {
    let launched = std::env::current_exe().and_then(|program| {
        // The streams the launcher gave, as the agent had them before restarts: a startup
        // error still reaches a file the launcher redirected standard error to.
        let request = ChildRequest::new(program)
            .args(arguments)
            .stdin(ChildStdio::inherit())
            .stdout(ChildStdio::inherit())
            .stderr(ChildStdio::inherit());
        launch(request, Policies::ALL, |request, name| request.args([STARTED_SIGNAL_OPTION, name]))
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

/// Starts `request`, born with `policies`, with the name of the started signal's pipe handed to it by
/// `with_signal`, as the second process of a restart, then waits for it to serve or end.
///
/// The error is one from before the child runs unattended: a child this cannot keep a
/// handle to wait with is ended. From then on a failure is the child's to report, and this
/// returns how it ended.
pub(crate) fn launch(
    request: ChildRequest,
    policies: Policies,
    with_signal: impl FnOnce(ChildRequest, &str) -> ChildRequest,
) -> io::Result<Launched> {
    let descriptor = restricted_descriptor()?;
    // Without it, a program of the user could open this process and copy the full handle
    // out of it during the window, as it can through the launcher's handle. The second
    // process is told how it went and reports the restart as failed if it did not work.
    let restricted = restrict_process_and_threads(&descriptor);
    let name = SignalName::random()?;
    let pipe = create_signal_pipe(&name)?;
    let request = with_signal(request, &name.to_string());
    let created = create_process(&request, Some(&descriptor), DETACHED_PROCESS, policies)?;
    let opened = Instant::now();
    let kept = keep_wait_access(&created);
    let child_id = created.id;
    let kept = match kept {
        Ok(kept) => kept,
        Err(error) => {
            // Nothing to wait with: end the child rather than leave an agent nobody watches.
            // SAFETY: `created.process` is open with full access.
            unsafe { TerminateProcess(created.process.as_raw_handle(), 1) };
            return Err(error);
        }
    };
    // Both full-access handles close here: the thread first, then the process.
    drop(created);
    let full_access_held = opened.elapsed();
    drop(request);

    let served =
        talk_to_the_second_process(&pipe, &kept, child_id, restriction_status(&restricted))
            .unwrap_or(false);
    let code = if served { 0 } else { exit_code_of(&kept).unwrap_or(1) };
    Ok(Launched { code, full_access_held })
}

/// The status the first process sends for how restricting itself went.
fn restriction_status(restricted: &io::Result<()>) -> u32 {
    match restricted {
        Ok(()) => 0,
        Err(error) => error
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok())
            .filter(|&code| code != 0)
            .unwrap_or(NO_ERROR_CODE),
    }
}

/// The restart's outcome in the second process, from the status the first one sent.
fn restriction_outcome(status: u32) -> MeasureOutcome {
    if status == 0 {
        return MeasureOutcome::Applied;
    }
    let cause = if status == NO_ERROR_CODE {
        "an error without a code".to_owned()
    } else {
        io::Error::from_raw_os_error(status.cast_signed()).to_string()
    };
    MeasureOutcome::Failed(io::Error::other(format!(
        "(first process of the restart): expected its own access list restricted | received: \
         {cause}"
    )))
}

/// The server end of the started signal's pipe: one instance, only for the user, no remote
/// client, overlapped so a wait for a client can end when the child does.
fn create_signal_pipe(name: &SignalName) -> io::Result<OwnedHandle> {
    let sid = CurrentUser::query()?.sid_string()?;
    // Owner: the user, even in an elevated process. Protected list: all access for the user.
    let security = SecurityDescriptor::from_sddl(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(u32::MAX),
        lpSecurityDescriptor: security.as_raw(),
        bInheritHandle: 0,
    };
    let path = wide(&name.pipe_path());
    // SAFETY: the name is NUL-terminated and the attributes outlive the call.
    let handle = unsafe {
        CreateNamedPipeW(
            path.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64,
            64,
            0,
            &raw const attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error(&format!("CreateNamedPipeW({name})")));
    }
    // SAFETY: the call succeeded, so `handle` is an open handle this code owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Waits for the second process on `pipe`, tells it how restricting this process went,
/// and returns whether it said it serves. False when it ended first. A client that is
/// not process `child_id` is let go before anything is sent.
fn talk_to_the_second_process(
    pipe: &OwnedHandle,
    child: &OwnedHandle,
    child_id: u32,
    restriction: u32,
) -> io::Result<bool> {
    loop {
        // SAFETY: `pipe` is an overlapped server end; `overlapped` lives until the call
        // completes, which `overlapped_io` waits for.
        let connected = overlapped_io(pipe, child, |overlapped| unsafe {
            ConnectNamedPipe(pipe.as_raw_handle(), overlapped)
        });
        match connected {
            Ok(None) => return Ok(false),
            Ok(Some(_)) if client_process_id(pipe)? == child_id => break,
            Ok(Some(_)) => {}
            // A client that connected and left before the call: not the child, which
            // keeps its end open.
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA.cast_signed()) => {}
            Err(error) => return Err(error),
        }
        // SAFETY: `pipe` is a connected server end.
        if unsafe { DisconnectNamedPipe(pipe.as_raw_handle()) } == 0 {
            return Err(last_error("DisconnectNamedPipe"));
        }
    }
    let status = restriction.to_le_bytes();
    let length = u32::try_from(status.len()).unwrap_or(u32::MAX);
    // SAFETY: `status` outlives the call, which `overlapped_io` waits for.
    let written = overlapped_io(pipe, child, |overlapped| unsafe {
        WriteFile(pipe.as_raw_handle(), status.as_ptr(), length, ptr::null_mut(), overlapped)
    })?;
    if written != Some(length) {
        return Ok(false);
    }
    let mut byte = [0_u8; 1];
    // SAFETY: `byte` outlives the call, which `overlapped_io` waits for.
    let read = overlapped_io(pipe, child, |overlapped| unsafe {
        ReadFile(pipe.as_raw_handle(), byte.as_mut_ptr(), 1, ptr::null_mut(), overlapped)
    })?;
    Ok(read == Some(1) && byte[0] == SERVES)
}

/// Starts one overlapped operation on `pipe` with `start` and waits until it completes or
/// `child` ends: the bytes transferred, or `None` when `child` ended first, in which case
/// the operation is cancelled and waited for before this returns.
fn overlapped_io(
    pipe: &OwnedHandle,
    child: &OwnedHandle,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<Option<u32>> {
    // SAFETY: plain values: a manual-reset event, not signalled, without a name.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(last_error("CreateEventW"));
    }
    // SAFETY: the call succeeded, so `event` is open and this code owns it.
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    // SAFETY: OVERLAPPED is plain data, valid zeroed.
    let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
    overlapped.hEvent = event.as_raw_handle();
    if start(&raw mut overlapped) == 0 {
        // SAFETY: reads this thread's last error, which `start` just set.
        match unsafe { GetLastError() } {
            // The client connected between the creation of the pipe and the call.
            ERROR_PIPE_CONNECTED => return Ok(Some(0)),
            ERROR_IO_PENDING => {}
            code => return Err(io::Error::from_raw_os_error(code.cast_signed())),
        }
        let handles = [event.as_raw_handle(), child.as_raw_handle()];
        // SAFETY: both handles are open with SYNCHRONIZE.
        let woken = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if woken == WAIT_OBJECT_0 + 1 {
            // SAFETY: `overlapped` names the operation just started on `pipe`; the result
            // is waited for below, so `overlapped` and the buffer outlive it.
            unsafe { CancelIoEx(pipe.as_raw_handle(), &raw const overlapped) };
            let mut ignored = 0_u32;
            // SAFETY: as above; waits for the cancelled operation to finish.
            unsafe {
                GetOverlappedResult(
                    pipe.as_raw_handle(),
                    &raw const overlapped,
                    &raw mut ignored,
                    1,
                )
            };
            return Ok(None);
        }
        if woken != WAIT_OBJECT_0 {
            // The wait failed, so the operation may still run: cancel and drain it first.
            let error = last_error("WaitForMultipleObjects");
            // SAFETY: as above.
            unsafe { CancelIoEx(pipe.as_raw_handle(), &raw const overlapped) };
            let mut ignored = 0_u32;
            // SAFETY: as above.
            unsafe {
                GetOverlappedResult(
                    pipe.as_raw_handle(),
                    &raw const overlapped,
                    &raw mut ignored,
                    1,
                )
            };
            return Err(error);
        }
    }
    let mut transferred = 0_u32;
    // SAFETY: the operation completed; `transferred` is writable.
    let ok = unsafe {
        GetOverlappedResult(pipe.as_raw_handle(), &raw const overlapped, &raw mut transferred, 1)
    };
    if ok == 0 {
        return Err(last_error("GetOverlappedResult"));
    }
    Ok(Some(transferred))
}

/// The process id of the client connected to the server end `pipe`.
fn client_process_id(pipe: &OwnedHandle) -> io::Result<u32> {
    let mut id = 0_u32;
    // SAFETY: `pipe` is a connected server end; `id` is writable.
    if unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle(), &raw mut id) } == 0 {
        return Err(last_error("GetNamedPipeClientProcessId"));
    }
    Ok(id)
}

/// The second process's side: opens the pipe `name`, which the user must own, and reads
/// how the first process's restriction went. The pipe is not inheritable, so no program
/// the agent starts holds it open after the agent closed it.
pub(super) fn connect(name: &SignalName) -> io::Result<(File, MeasureOutcome)> {
    let mut pipe = open_signal_pipe(name, CONNECT_WAIT)?;
    ensure_owned_by_current_user(&pipe)?;
    let mut status = [0_u8; 4];
    pipe.read_exact(&mut status).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "(started signal {name}): expected the first process's restriction status | \
                 received: {error}"
            ),
        )
    })?;
    Ok((pipe, restriction_outcome(u32::from_le_bytes(status))))
}

/// Opens the pipe `name` as a client, waiting up to `wait` while another client holds it.
fn open_signal_pipe(name: &SignalName, wait: Duration) -> io::Result<File> {
    let path = name.pipe_path();
    let wide_path = wide(&path);
    let deadline = Instant::now() + wait;
    loop {
        // SECURITY_IDENTIFICATION: the first process may learn who connected, and may not
        // act as that user.
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&path);
        match opened {
            Ok(pipe) => return Ok(pipe),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed()) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!(
                            "(started signal {name}): expected the pipe free within {wait:?} | \
                             received: still busy"
                        ),
                    ));
                }
                // At least 1 ms: 0 asks for the pipe's default wait instead.
                let left_ms = u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1);
                // SAFETY: the name is NUL-terminated. The result does not matter: the next
                // attempt reports what happened.
                unsafe { WaitNamedPipeW(wide_path.as_ptr(), left_ms) };
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "(started signal {name}): expected the first process's pipe | received: {error}"
                    ),
                ));
            }
        }
    }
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

#[cfg(test)]
mod tests;
