// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: `VirtualLock` for pages; working set, error mode, crash reporting and the
//! access lists of the process, its threads and what it creates later.

#![allow(unsafe_code)]

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr;
use std::sync::{Mutex, PoisonError};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    ACL, GetTokenInformation, SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_DEFAULT_DACL,
    TOKEN_QUERY, TokenDefaultDacl,
};
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WerSetFlags};
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetProcessIdOfThread, GetProcessWorkingSetSize,
    OpenProcessToken, OpenThread, PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, SetProcessWorkingSetSize, THREAD_ALL_ACCESS,
    THREAD_QUERY_LIMITED_INFORMATION,
};

use super::{Hardening, HardeningScope, MeasureOutcome};
use crate::mitigation::Policies;
use crate::process::windows::{CreatedProcess, create_process};
use crate::process::{ChildProcess, ChildRequest};
use crate::win32::{CurrentUser, SecurityDescriptor, last_error};

/// Used if `GetSystemInfo` reports no page size, which it never does.
const FALLBACK_PAGE_SIZE: usize = 4096;

/// How much the working set minimum grows. `VirtualLock` can hold only about the minimum
/// working set, which defaults to a few hundred KiB; 4 MiB is ample for keys and tokens.
const WORKING_SET_HEADROOM: usize = 4 * 1024 * 1024;

/// What the user's own processes may still do to the daemon's process and threads.
///
/// On a process: see that it runs, wait for it to exit, end it. The same bits on a thread
/// are SYNCHRONIZE, THREAD_RESUME and THREAD_TERMINATE: none of them suspends a thread or
/// reads or changes its context. One list serves both kinds because the token's default
/// list, which threads and child processes are born with, cannot tell them apart.
const OWNER_ACCESS: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;

/// Full access to a process or a thread.
const FULL_ACCESS: u32 = PROCESS_ALL_ACCESS;
const _: () = assert!(PROCESS_ALL_ACCESS == THREAD_ALL_ACCESS, "one list serves both kinds");

pub(super) fn page_size() -> usize {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: `info` is a writable SYSTEM_INFO.
    unsafe { GetSystemInfo(&raw mut info) };
    usize::try_from(info.dwPageSize).ok().filter(|size| *size > 0).unwrap_or(FALLBACK_PAGE_SIZE)
}

// `VirtualLock` and `VirtualUnlock` act on the pages, never on the bytes: an address that
// is not committed fails instead of faulting. That is why these take a plain address and
// are safe to call with any value.

pub(super) fn pin_pages(start: usize, length: usize) -> io::Result<()> {
    // SAFETY: see above; nothing at the address is read or written.
    if unsafe { VirtualLock(ptr::with_exposed_provenance(start), length) } == 0 {
        return Err(last_error("VirtualLock"));
    }
    Ok(())
}

pub(super) fn unpin_pages(start: usize, length: usize) -> io::Result<()> {
    // SAFETY: see above; nothing at the address is read or written.
    if unsafe { VirtualUnlock(ptr::with_exposed_provenance(start), length) } == 0 {
        return Err(last_error("VirtualUnlock"));
    }
    Ok(())
}

pub(super) fn harden_process(scope: HardeningScope) -> Hardening {
    let copy = |error: &io::Error| io::Error::new(error.kind(), error.to_string());
    let (process, default, threads) = match restricted_sddl() {
        Ok(sddl) => match SecurityDescriptor::from_sddl(&sddl) {
            Ok(descriptor) => {
                let process = outcome(descriptor.apply("the process", current_process()));
                // The default list changes before the sweep, so a thread created in
                // between is born restricted rather than missed.
                let default = match scope {
                    HardeningScope::Daemon => outcome(restrict_default_access(&descriptor, sddl)),
                    // Nothing to open a window for: a leaf never goes back.
                    HardeningScope::Leaf => outcome(descriptor.dacl().and_then(set_default_dacl)),
                };
                (process, default, outcome(restrict_threads(&descriptor)))
            }
            Err(error) => {
                let (first, second) = (copy(&error), copy(&error));
                (
                    MeasureOutcome::Failed(error),
                    MeasureOutcome::Failed(first),
                    MeasureOutcome::Failed(second),
                )
            }
        },
        Err(error) => {
            // io::Error is not Clone; the measures failed for the same reason.
            let (first, second) = (copy(&error), copy(&error));
            (
                MeasureOutcome::Failed(error),
                MeasureOutcome::Failed(first),
                MeasureOutcome::Failed(second),
            )
        }
    };
    Hardening {
        working_set_raised: raise_working_set(),
        error_dialogs_suppressed: suppress_error_dialogs(),
        crash_report_heap_excluded: exclude_heap_from_crash_reports(),
        process_access_restricted: process,
        thread_access_restricted: threads,
        default_access_restricted: default,
        ..Hardening::unsupported()
    }
}

/// What a spawn window needs: the default list the token had before hardening, and the
/// restricted one to put back.
struct DefaultAccess {
    /// The `TOKEN_DEFAULT_DACL` structure and the list it points into, as the system
    /// returned them. u64 elements give the alignment the structure needs.
    original: Vec<u64>,
    restricted_sddl: String,
}

/// Set once [`HardeningScope::Daemon`] restricted the default list. The lock also makes
/// concurrent spawns share one window instead of interleaving restore and restrict.
static DEFAULT_ACCESS: Mutex<Option<DefaultAccess>> = Mutex::new(None);

fn restrict_default_access(descriptor: &SecurityDescriptor, sddl: String) -> io::Result<()> {
    let mut state = DEFAULT_ACCESS.lock().unwrap_or_else(PoisonError::into_inner);
    let original = match state.take() {
        // Hardened twice: the first call already saved the user's normal list.
        Some(saved) => saved.original,
        None => query_default_dacl()?,
    };
    set_default_dacl(descriptor.dacl()?)?;
    *state = Some(DefaultAccess { original, restricted_sddl: sddl });
    Ok(())
}

/// Runs `work` with the user's normal default list in place, when
/// [`HardeningScope::Daemon`] restricted it; otherwise just runs it.
///
/// The error is the one that kept the restricted list from coming back, in which case
/// `work`'s result is dropped.
pub(super) fn with_open_window<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    let state = DEFAULT_ACCESS.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(access) = state.as_ref() else {
        return Ok(work());
    };
    let restricted = SecurityDescriptor::from_sddl(&access.restricted_sddl)?;
    // SAFETY: `original` holds the TOKEN_DEFAULT_DACL the system wrote, for which it is
    // aligned, and the list it points to lies inside the same buffer.
    let original = unsafe { (*access.original.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    set_default_dacl(original)?;
    let mut window = SpawnWindow { restricted: &restricted, closed: false };
    let value = work();
    window.close()?;
    Ok(value)
}

/// Spawns `request` as [`spawn_restricted_after`] does, with nothing to prepare.
pub(super) fn spawn_restricted(request: ChildRequest) -> io::Result<ChildProcess> {
    spawn_restricted_after(|| Ok((request, ()))).map(|(child, ())| child)
}

/// Runs `prepare` with the user's normal default list in place, then creates the child it
/// describes, and hands back what else `prepare` made.
///
/// The child is created with the restricted descriptor passed explicitly for its process
/// object and its primary thread, so both are born restricted, while the token's default
/// list is still the user's normal one. Leaving the default list at the restricted one
/// would be simpler, but then everything else the kernel and the loader make for the child
/// before its `main` takes that list too, and the child's own token starts with a copy of
/// it. A child that is not an administrator (Administrators is deny-only in an unelevated
/// token) is left without access to objects of its own that COM needs, and its window
/// toolkit fails. With the normal list the child starts as any program of the user's does,
/// and hardens itself from `main` (see [`HardeningScope::Leaf`]).
///
/// It is one window: the restricted list goes back as soon as the child exists, and the
/// threads created meanwhile are swept only after that, so the child starts without
/// waiting for the sweep.
pub(super) fn spawn_restricted_after<P>(
    prepare: impl FnOnce() -> io::Result<(ChildRequest, P)>,
) -> io::Result<(ChildProcess, P)> {
    let (created, prepared) = spawn_in_window(prepare, 0)?;
    Ok((ChildProcess::from(created), prepared))
}

/// [`spawn_restricted_after`] up to the handles `CreateProcess` returned, with
/// `extra_flags` added to its creation flags. A test reads the lists off the handles, and
/// starts the child suspended.
fn spawn_in_window<P>(
    prepare: impl FnOnce() -> io::Result<(ChildRequest, P)>,
    extra_flags: u32,
) -> io::Result<(CreatedProcess, P)> {
    let state = DEFAULT_ACCESS.lock().unwrap_or_else(PoisonError::into_inner);
    let Some(access) = state.as_ref() else {
        let (request, prepared) = prepare()?;
        return Ok((create_process(&request, None, extra_flags, Policies::ALL)?, prepared));
    };
    let restricted = SecurityDescriptor::from_sddl(&access.restricted_sddl)?;
    // SAFETY: `original` holds the TOKEN_DEFAULT_DACL the system wrote, for which it is
    // aligned, and the list it points to lies inside the same buffer.
    let original = unsafe { (*access.original.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
    set_default_dacl(original)?;
    // From here the window closes whatever happens, on a panic too.
    let mut window = SpawnWindow { restricted: &restricted, closed: false };
    // The request goes with the closure, so the child's ends of the pipes close here.
    let created = prepare().and_then(|(request, prepared)| {
        create_process(&request, Some(&restricted), extra_flags, Policies::ALL)
            .map(|created| (created, prepared))
    });
    // Puts the restricted list back, then sweeps the threads.
    match (created, window.close()) {
        (created, Ok(())) => created,
        (Ok((created, _)), Err(error)) => {
            // Threads born in the window may still be open: no child rather than that.
            let mut child = ChildProcess::from(created);
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
        (Err(error), Err(_)) => Err(error),
    }
}

/// The time the user's normal default list is in place. Closing it puts the restricted
/// list back and sweeps the threads created meanwhile; dropping it unclosed, on a panic,
/// does the same.
struct SpawnWindow<'a> {
    restricted: &'a SecurityDescriptor,
    closed: bool,
}

impl SpawnWindow<'_> {
    fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        set_default_dacl(self.restricted.dacl()?)?;
        restrict_threads(self.restricted)
    }
}

impl Drop for SpawnWindow<'_> {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.close();
        }
    }
}

/// The token's default list as the system returns it: a TOKEN_DEFAULT_DACL followed by
/// the list it points to.
fn query_default_dacl() -> io::Result<Vec<u64>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the process pseudo handle is valid and `token` is a writable slot.
    if unsafe { OpenProcessToken(current_process(), TOKEN_QUERY, &raw mut token) } == 0 {
        return Err(last_error("OpenProcessToken(TOKEN_QUERY)"));
    }
    // SAFETY: the call succeeded, so `token` is an open handle this code owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut needed = 0_u32;
    // SAFETY: a null buffer of length zero asks only for the size.
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            ptr::null_mut(),
            0,
            &raw mut needed,
        )
    };
    let mut buffer = vec![0_u64; (needed as usize).div_ceil(8).max(1)];
    // SAFETY: `buffer` is writable for the length passed and aligned for the structure.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return Err(last_error("GetTokenInformation(TokenDefaultDacl)"));
    }
    Ok(buffer)
}

fn outcome(result: io::Result<()>) -> MeasureOutcome {
    result.map_or_else(MeasureOutcome::Failed, |()| MeasureOutcome::Applied)
}

fn current_process() -> HANDLE {
    // SAFETY: the pseudo handle of the current process is always valid.
    unsafe { GetCurrentProcess() }
}

fn raise_working_set() -> MeasureOutcome {
    let process = current_process();
    let (mut minimum, mut maximum) = (0_usize, 0_usize);
    // SAFETY: both outputs are writable usize slots.
    if unsafe { GetProcessWorkingSetSize(process, &raw mut minimum, &raw mut maximum) } == 0 {
        return MeasureOutcome::Failed(last_error("GetProcessWorkingSetSize"));
    }
    // The maximum is a soft limit by default; it grows by as much so that it never falls
    // below the new minimum, which the call would reject.
    let (minimum, maximum) =
        (minimum + WORKING_SET_HEADROOM, maximum.saturating_add(WORKING_SET_HEADROOM));
    // SAFETY: the pseudo handle carries PROCESS_SET_QUOTA; the sizes are plain values.
    let ok = unsafe { SetProcessWorkingSetSize(process, minimum, maximum) };
    if ok == 0 {
        return MeasureOutcome::Failed(last_error("SetProcessWorkingSetSize"));
    }
    MeasureOutcome::Applied
}

fn suppress_error_dialogs() -> MeasureOutcome {
    // SAFETY: `GetErrorMode` only reads a process flag.
    let current = unsafe { GetErrorMode() };
    // SAFETY: `SetErrorMode` only sets a process flag; it cannot fail.
    unsafe { SetErrorMode(current | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
    MeasureOutcome::Applied
}

/// `WER_FAULT_REPORTING_FLAG_NOHEAP` is the documented per-process way to keep the heap,
/// where the secrets live, out of Windows Error Reporting dumps. `WerAddExcludedApplication`
/// was not used: it writes a registry value keyed by executable name that outlives the
/// process. Dumps an administrator configures under `LocalDumps` are not affected.
fn exclude_heap_from_crash_reports() -> MeasureOutcome {
    // SAFETY: `WerSetFlags` only sets a flag of the current process.
    let status = unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP) };
    if status < 0 {
        return MeasureOutcome::Failed(io::Error::other(format!(
            "(WerSetFlags): expected S_OK | received: HRESULT {status:#010x}"
        )));
    }
    MeasureOutcome::Applied
}

/// The access list for the process, its threads and what it creates later, as SDDL: full
/// access for SYSTEM and Administrators, [`OWNER_ACCESS`] for the user.
///
/// The OWNER RIGHTS (`OW`) entry matters as much as the user's: without it the owner of an
/// object implicitly holds READ_CONTROL and WRITE_DAC, and could rewrite this list to
/// grant itself the rest.
fn restricted_access_sddl(user_sid: &str) -> String {
    format!(
        "D:P(A;;{FULL_ACCESS:#x};;;SY)(A;;{FULL_ACCESS:#x};;;BA)\
         (A;;{OWNER_ACCESS:#x};;;{user_sid})(A;;{OWNER_ACCESS:#x};;;OW)"
    )
}

fn restricted_sddl() -> io::Result<String> {
    let sid = CurrentUser::query()?.sid_string()?;
    Ok(restricted_access_sddl(&sid))
}

/// The restricted access list for the current user, as a descriptor to give a child at
/// its creation.
pub(crate) fn restricted_descriptor() -> io::Result<SecurityDescriptor> {
    SecurityDescriptor::from_sddl(&restricted_sddl()?)
}

/// Gives this process and its threads `descriptor`, and leaves the token's default list
/// alone: for a process that starts a child with the user's normal default list, and
/// hands it nothing it would want the user's other programs to reach.
pub(crate) fn restrict_process_and_threads(descriptor: &SecurityDescriptor) -> io::Result<()> {
    descriptor.apply("the process", current_process())?;
    restrict_threads(descriptor)
}

/// Rewrites the access list of every thread of this process that is still open to the
/// user. Threads get the token's default list, which normally gives the user full access,
/// so a process of the same user could suspend one and rewrite its context.
///
/// Idempotent, so it runs at hardening time and after every spawn window. A thread that
/// refuses WRITE_DAC to this process already carries the restricted list, set by an
/// earlier sweep or inherited from the default list: the user's normal list grants
/// WRITE_DAC, the restricted one does not.
fn restrict_threads(descriptor: &SecurityDescriptor) -> io::Result<()> {
    // `apply` names the call in its error, which keeps the kind but not the system's code.
    walk_threads_or_fall_back(
        next_own_thread,
        // `apply` names the call in its error, which keeps the kind but not the code.
        |thread: &OwnedHandle| match descriptor.apply("a thread", thread.as_raw_handle()) {
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
            applied => applied,
        },
        || restrict_threads_from_snapshot(descriptor),
    )
}

/// Walks threads with `next` (given the thread before, `None` for the first), handing each
/// to `visit`. When `next` fails with an `NTSTATUS` other than the end of the list, the walk
/// cannot step past that thread, so `fall_back` sweeps them all the slow way instead: no
/// thread is left unswept, and the sweep does not fail for it.
///
/// `NtGetNextThread` opens each thread with MAXIMUM_ALLOWED, and every list this code sets
/// grants the owner something, so the walk is not expected to fail; the unelevated tests
/// see none. The fallback is for what nobody has seen.
fn walk_threads_or_fall_back<T>(
    mut next: impl FnMut(Option<&T>) -> Result<Option<T>, i32>,
    mut visit: impl FnMut(&T) -> io::Result<()>,
    fall_back: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let mut previous: Option<T> = None;
    loop {
        match next(previous.as_ref()) {
            Ok(Some(thread)) => {
                visit(&thread)?;
                previous = Some(thread);
            }
            Ok(None) => return Ok(()),
            Err(_status) => return fall_back(),
        }
    }
}

/// Every thread of this process from a system-wide snapshot, restricted where the user can
/// still change its list. Slow (tens of milliseconds); only the fallback of the walk.
fn restrict_threads_from_snapshot(descriptor: &SecurityDescriptor) -> io::Result<()> {
    // SAFETY: `GetCurrentProcessId` takes no arguments and cannot fail.
    let process_id = unsafe { GetCurrentProcessId() };
    for thread_id in thread_ids(process_id)? {
        // SAFETY: plain values; the result is checked before use.
        let thread =
            unsafe { OpenThread(WRITE_DAC | THREAD_QUERY_LIMITED_INFORMATION, 0, thread_id) };
        if thread.is_null() {
            let code = io::Error::last_os_error().raw_os_error();
            // The thread ended after the snapshot, or is restricted already.
            if code == Some(ERROR_INVALID_PARAMETER as i32)
                || code == Some(ERROR_ACCESS_DENIED as i32)
            {
                continue;
            }
            return Err(last_error(&format!("OpenThread({thread_id}, WRITE_DAC)")));
        }
        // SAFETY: the call succeeded, so `thread` is an open handle this code owns.
        let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
        // SAFETY: `thread` is open with THREAD_QUERY_LIMITED_INFORMATION.
        let owner = unsafe { GetProcessIdOfThread(thread.as_raw_handle()) };
        if owner == 0 {
            return Err(last_error("GetProcessIdOfThread"));
        }
        // A thread id freed after the snapshot can already belong to another process.
        if owner != process_id {
            continue;
        }
        descriptor.apply("a thread", thread.as_raw_handle())?;
    }
    Ok(())
}

/// `NTSTATUS` of `NtGetNextThread` once no thread is left.
const STATUS_NO_MORE_ENTRIES: i32 = 0x8000_001A_u32 as i32;
/// Asks for whatever access the thread's list grants, so a thread that already carries the
/// restricted list still opens, and the sweep can step past it. From `winnt.h`.
const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

// Exported by ntdll since Windows Vista and not in windows-sys. Linked by name, so no
// import library is needed.
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    /// Opens the thread of `process` that follows `thread` (the first when null) with
    /// `desired_access`; `STATUS_NO_MORE_ENTRIES` after the last one.
    fn NtGetNextThread(
        process: HANDLE,
        thread: HANDLE,
        desired_access: u32,
        handle_attributes: u32,
        flags: u32,
        next_thread: *mut HANDLE,
    ) -> i32;
}

/// The thread of this process after `previous` (the first when `None`), opened with the
/// most access this process has to it; `Ok(None)` after the last one, `Err` with the
/// `NTSTATUS` when the system refuses.
///
/// It walks this process's own list of threads. A system-wide snapshot of every thread,
/// as `CreateToolhelp32Snapshot` takes, cost 40 to 50 ms on a busy desktop, at the start
/// of every dialog; and its thread ids could change hands before they were opened.
fn next_own_thread(previous: Option<&OwnedHandle>) -> Result<Option<OwnedHandle>, i32> {
    let mut next: HANDLE = ptr::null_mut();
    let cursor = previous.map_or(ptr::null_mut(), AsRawHandle::as_raw_handle);
    // SAFETY: the process pseudo handle is valid, `cursor` is null or an open thread
    // handle of this process, and `next` is a writable slot.
    let status =
        unsafe { NtGetNextThread(current_process(), cursor, MAXIMUM_ALLOWED, 0, 0, &raw mut next) };
    if status == STATUS_NO_MORE_ENTRIES {
        return Ok(None);
    }
    if status < 0 {
        return Err(status);
    }
    // SAFETY: the call succeeded, so `next` is a new handle this code owns.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(next) }))
}

/// The ids of the threads of process `process_id`, from a system-wide snapshot.
fn thread_ids(process_id: u32) -> io::Result<Vec<u32>> {
    // SAFETY: plain values; the result is checked before use.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateToolhelp32Snapshot"));
    }
    // SAFETY: the call succeeded, so `snapshot` is an open handle this code owns.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry =
        THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..THREADENTRY32::default() };
    let mut ids = Vec::new();
    // SAFETY: `entry` is writable and its size field is set.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &raw mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == process_id {
            ids.push(entry.th32ThreadID);
        }
        // SAFETY: as above.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &raw mut entry) } != 0;
    }
    if io::Error::last_os_error().raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(last_error("Thread32Next"));
    }
    Ok(ids)
}

/// Makes `dacl` the token's default list; the system copies it.
fn set_default_dacl(dacl: *mut ACL) -> io::Result<()> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the process pseudo handle is valid and `token` is a writable slot.
    if unsafe { OpenProcessToken(current_process(), TOKEN_ADJUST_DEFAULT, &raw mut token) } == 0 {
        return Err(last_error("OpenProcessToken(TOKEN_ADJUST_DEFAULT)"));
    }
    // SAFETY: the call succeeded, so `token` is an open handle this code owns.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let default_dacl = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
    // SAFETY: `default_dacl` and the list it points to outlive the call; the system copies
    // the list into the token.
    let ok = unsafe {
        SetTokenInformation(
            token.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const default_dacl).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetTokenInformation(TokenDefaultDacl)"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::{Child, ChildStdout, Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, mpsc};
    use std::thread::{self, JoinHandle};

    use windows_sys::Win32::Foundation::{CompareObjectHandles, ERROR_PRIVILEGE_NOT_HELD};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_KERNEL_OBJECT,
    };
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
        InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE, SetSecurityDescriptorDacl,
        WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;
    use windows_sys::Win32::System::Threading::{
        CREATE_SUSPENDED, CreateEventW, GetCurrentThread, GetCurrentThreadId, OpenEventW,
        OpenProcess, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_VM_OPERATION,
        PROCESS_VM_READ, PROCESS_VM_WRITE, THREAD_GET_CONTEXT, THREAD_SET_CONTEXT,
        THREAD_SUSPEND_RESUME,
    };

    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, GetThreadId, OpenThread};

    use super::*;
    use crate::ipc::tests::unique_endpoint;
    use crate::ipc::{Listener, Stream};
    use crate::memory::tests::{
        HARDENED_CHILD_VARIABLE, assert_child_test_passed, hardened_child_command,
        hardened_child_role,
    };

    use crate::process::ChildStdio;
    use crate::win32::from_wide_nul;
    use crate::win32::{LocalAllocation, wide};

    /// The rights needed to take over a thread.
    const THREAD_TAKEOVER: u32 = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT;

    /// What another process needs to read, change or run code in a process, or to copy a
    /// handle out of it. The daemon denies them to the user for itself, and a child it
    /// starts must have them denied from its creation.
    const PROCESS_TAKEOVER: [(&str, u32); 5] = [
        ("PROCESS_VM_READ", PROCESS_VM_READ),
        ("PROCESS_VM_WRITE", PROCESS_VM_WRITE),
        ("PROCESS_VM_OPERATION", PROCESS_VM_OPERATION),
        ("PROCESS_CREATE_THREAD", PROCESS_CREATE_THREAD),
        ("PROCESS_DUP_HANDLE", PROCESS_DUP_HANDLE),
    ];

    /// Printed by a hardened child once it is ready to be probed, followed by the ids to
    /// probe; it then waits for its stdin to close.
    const READY_MARKER: &str = "chaveiro-hardened-child-ready";
    const ECHO_PREFIX: &str = "chaveiro-echo:";

    // Roles a re-executed test binary plays, in `HARDENED_CHILD_VARIABLE`.
    const DAEMON_ROLE: &str = "daemon";
    const LEAF_ROLE: &str = "leaf";
    /// A hardened daemon that starts a restricted child and reports it.
    const RESTRICTED_SPAWNER_ROLE: &str = "restricted-spawner";
    /// Echoes one line, then waits for its stdin to close.
    const ECHO_ROLE: &str = "echo";
    /// Proves its token has the normal default list (a pipe and a piped child), then echoes.
    const PIPE_AND_SPAWN_ROLE: &str = "pipe-and-spawn";
    /// A hardened daemon that starts a reporting child with `spawn_restricted_after`.
    const BIRTH_SPAWNER_ROLE: &str = "birth-spawner";
    /// Says how it was born, over its standard streams.
    const BIRTH_REPORT_ROLE: &str = "birth-report";
    /// Restricts its process and threads as the first process of a restart does.
    const RESTART_LAUNCHER_ROLE: &str = "restart-launcher";
    const STRAY_NAME_VARIABLE: &str = "CHAVEIRO_TEST_STRAY_NAME";
    const STRAY_VALUE_VARIABLE: &str = "CHAVEIRO_TEST_STRAY_VALUE";
    const EXTRA_VARIABLE: &str = "CHAVEIRO_TEST_EXTRA_VARIABLE";
    const EXTRA_VALUE: &str = "a value with \"quotes\", spaces and a trailing backslash\\";
    const REPORT_PREFIX: &str = "chaveiro-report:";
    /// How many arguments `hardened_child_command` gives the test binary before the ones a
    /// test adds: the filter, `--exact`, `--nocapture` and `--test-threads=1`.
    const LIBTEST_ARGUMENTS: usize = 4;
    /// Arguments the command line must carry whole. They are filters for the test harness,
    /// which with `--exact` match no test, so none starts with a dash.
    const TRICKY_ARGUMENTS: [&str; 8] = [
        "plain",
        "",
        "two words",
        "quote\"inside",
        "trailing backslash\\",
        "backslashes\\\\\"before a quote",
        "ends with backslashes \\\\",
        "ünïcode ✓",
    ];

    /// Whether this process's token has Administrators enabled, which is what the
    /// restricted access list grants full access to.
    ///
    /// Elevation is the wrong question: a token restricted with `runas /trustlevel` reports
    /// itself elevated but holds Administrators for deny only.
    fn current_process_acts_as_administrator() -> bool {
        // u32 elements give a SID's alignment.
        let mut sid = [0_u32; SECURITY_MAX_SID_SIZE as usize / 4];
        let mut size = SECURITY_MAX_SID_SIZE;
        // SAFETY: `sid` is writable for `size` bytes; no domain SID is needed.
        let created = unsafe {
            CreateWellKnownSid(
                WinBuiltinAdministratorsSid,
                ptr::null_mut(),
                sid.as_mut_ptr().cast(),
                &raw mut size,
            )
        };
        assert_ne!(created, 0, "(CreateWellKnownSid): {}", io::Error::last_os_error());
        let mut member = 0;
        // SAFETY: a null token means the caller's; the SID is valid and `member` writable.
        let checked = unsafe {
            CheckTokenMembership(ptr::null_mut(), sid.as_mut_ptr().cast(), &raw mut member)
        };
        assert_ne!(checked, 0, "(CheckTokenMembership): {}", io::Error::last_os_error());
        member != 0
    }

    /// `descriptor`'s access list rendered as SDDL.
    fn dacl_string(descriptor: PSECURITY_DESCRIPTOR) -> String {
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: the descriptor is valid and `text` is a writable slot.
        let ok = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &raw mut text,
                ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "(ConvertSecurityDescriptorToString): {}", io::Error::last_os_error());
        let _free = LocalAllocation(text.cast());
        // SAFETY: the call succeeded, so `text` is a NUL-terminated string.
        unsafe { from_wide_nul(text) }
    }

    /// The entries of an access list in SDDL, without the `D:` and flags before them: an
    /// object born with a default list is not marked protected, but holds the same entries.
    fn entries(sddl: &str) -> &str {
        sddl.find('(').map_or("", |start| &sddl[start..])
    }

    /// The entries of the restricted list for the current user, as the system renders them.
    fn expected_entries() -> String {
        let descriptor = SecurityDescriptor::from_sddl(&restricted_sddl().unwrap()).unwrap();
        entries(&dacl_string(descriptor.as_raw())).to_owned()
    }

    /// The entries of the access list of the object behind `object`.
    fn object_entries(object: HANDLE) -> String {
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `object` is open with READ_CONTROL; the unused outputs are null.
        let status = unsafe {
            GetSecurityInfo(
                object,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &raw mut descriptor,
            )
        };
        assert_eq!(status, 0, "(GetSecurityInfo): expected ERROR_SUCCESS | received: {status}");
        let _free = LocalAllocation(descriptor);
        entries(&dacl_string(descriptor)).to_owned()
    }

    /// Opens process `id` for `access`, returning the OS error code on failure.
    fn open_process(id: u32, access: u32) -> Result<OwnedHandle, i32> {
        // SAFETY: plain values; the result is checked before use.
        let handle = unsafe { OpenProcess(access, 0, id) };
        if handle.is_null() {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        // SAFETY: the call succeeded, so `handle` is an open handle this code owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    /// Opens thread `id` for `access`, returning the OS error code on failure.
    fn open_thread(id: u32, access: u32) -> Result<OwnedHandle, i32> {
        // SAFETY: plain values; the result is checked before use.
        let handle = unsafe { OpenThread(access, 0, id) };
        if handle.is_null() {
            return Err(io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
        // SAFETY: the call succeeded, so `handle` is an open handle this code owns.
        Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
    }

    /// Reads lines until one contains `needle`, returning everything read.
    fn read_until(reader: &mut impl BufRead, needle: &str) -> String {
        let mut seen = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(
                reader.read_line(&mut line).unwrap(),
                0,
                "(child output): expected a line with {needle} | received: {seen}"
            );
            seen.push_str(&line);
            if line.contains(needle) {
                return seen;
            }
        }
    }

    fn value_after<'a>(text: &'a str, key: &str) -> &'a str {
        let start = text.find(key).unwrap() + key.len();
        text[start..].split_whitespace().next().unwrap()
    }

    fn current_thread_id() -> u32 {
        // SAFETY: `GetCurrentThreadId` takes no arguments and cannot fail.
        unsafe { GetCurrentThreadId() }
    }

    /// Spawns `command` inside the window that gives new objects, and so the child, the
    /// user's normal access, running `during_window` just before.
    fn spawn_in_open_window(
        command: &mut Command,
        during_window: impl FnOnce(),
    ) -> io::Result<Child> {
        with_open_window(|| {
            during_window();
            command.spawn()
        })?
    }

    /// A command for this test binary in `role`, with piped stdin and stdout.
    fn piped_role_command(test: &str, role: &str) -> Command {
        let mut command = hardened_child_command(module_path!(), test);
        command.env(HARDENED_CHILD_VARIABLE, role).stdin(Stdio::piped()).stdout(Stdio::piped());
        command
    }

    /// Sends a line to a child in an echo role and checks it comes back.
    fn exchange_line(child: &mut Child) -> BufReader<ChildStdout> {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"ping\n").unwrap();
        stdin.flush().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let echoed = read_until(&mut stdout, ECHO_PREFIX);
        assert!(echoed.contains(&format!("{ECHO_PREFIX}ping")), "(echo): received {echoed}");
        stdout
    }

    fn echo_one_line() {
        let mut line = String::new();
        io::stdin().read_line(&mut line).unwrap();
        let mut stdout = io::stdout();
        stdout.write_all(format!("\n{ECHO_PREFIX}{line}").as_bytes()).unwrap();
        stdout.flush().unwrap();
        let _ = io::stdin().read(&mut [0_u8; 1]);
    }

    /// A pipe and a piped child of its own: possible only with the normal default list.
    fn pipe_and_spawn_then_echo(test: &str) {
        drop(io::pipe().unwrap());
        let mut grandchild = piped_role_command(test, ECHO_ROLE).spawn().unwrap();
        let _stdout = exchange_line(&mut grandchild);
        drop(grandchild.stdin.take());
        assert!(grandchild.wait().unwrap().success(), "(echo grandchild): expected success");
        echo_one_line();
    }

    /// Without Administrators, which the restricted list grants full access, an anonymous
    /// pipe is refused exactly while the restricted default list is in place.
    fn assert_default_access_restricted(administrator: bool, when: &str) {
        let pipe = io::pipe();
        if !administrator {
            let error = pipe.err().map(|error| error.kind());
            assert_eq!(
                error,
                Some(io::ErrorKind::PermissionDenied),
                "(std::io::pipe {when}): expected access denied"
            );
        }
    }

    fn assert_applied(name: &str, outcome: &MeasureOutcome) {
        assert!(outcome.is_applied(), "({name}): expected applied | received: {outcome}");
    }

    fn assert_common_measures(hardening: &Hardening) {
        assert_applied("error_dialogs_suppressed", &hardening.error_dialogs_suppressed);
        assert_applied("crash_report_heap_excluded", &hardening.crash_report_heap_excluded);
        assert_applied("process_access_restricted", &hardening.process_access_restricted);
        assert_applied("thread_access_restricted", &hardening.thread_access_restricted);
        // Users hold SeIncreaseWorkingSetPrivilege by default, but a token restricted
        // with `runas /trustlevel` does not.
        let working_set = &hardening.working_set_raised;
        assert!(
            match working_set {
                MeasureOutcome::Applied => true,
                // `last_error` keeps the code only in the message.
                MeasureOutcome::Failed(error) =>
                    error.to_string().ends_with(&format!("(os error {ERROR_PRIVILEGE_NOT_HELD})")),
                _ => false,
            },
            "(working_set_raised): expected applied | ERROR_PRIVILEGE_NOT_HELD | received: {working_set}"
        );
        assert!(!hardening.not_dumpable.is_applied());
    }

    /// A thread that reports its id and parks until `stop` is set.
    fn parked_thread(stop: &Arc<AtomicBool>) -> (JoinHandle<()>, u32) {
        let (report, id) = mpsc::channel();
        let stop = Arc::clone(stop);
        let handle = thread::spawn(move || {
            report.send(current_thread_id()).unwrap();
            while !stop.load(Ordering::Acquire) {
                thread::park();
            }
        });
        (handle, id.recv().unwrap())
    }

    /// The daemon's everyday work, done after hardening: none of it may break.
    fn assert_daemon_work_still_succeeds() {
        assert_eq!(thread::spawn(|| 6 * 7).join().unwrap(), 42, "(thread): expected 42");

        let endpoint = unique_endpoint("hardened");
        let listener = Listener::bind(&endpoint).unwrap();
        let mut client = Stream::connect(&endpoint).unwrap();
        let mut server = listener.accept().unwrap();
        client.write_all(b"hello").unwrap();
        let mut received = [0_u8; 5];
        server.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"hello", "(pipe): expected the bytes the client sent");
        assert_eq!(server.peer().unwrap().process_id(), std::process::id());

        let path =
            std::env::temp_dir().join(format!("chaveiro-test-hardened-{}", std::process::id()));
        std::fs::write(&path, b"still readable").unwrap();
        let contents = std::fs::read(&path);
        let _ = std::fs::remove_file(&path);
        assert_eq!(contents.unwrap(), b"still readable", "(file): expected the bytes written");
    }

    /// Prints the ready line with `report`, then waits for the parent to close stdin.
    fn report_and_wait(report: &str) {
        let mut stdout = io::stdout();
        stdout.write_all(format!("\n{READY_MARKER} {report}\n").as_bytes()).unwrap();
        stdout.flush().unwrap();
        let _ = io::stdin().read(&mut [0_u8; 1]);
    }

    fn run_daemon_child(test: &str) {
        let thread_before = current_thread_id();
        let hardening = crate::memory::harden_process(HardeningScope::Daemon);
        assert_common_measures(&hardening);
        assert_applied("default_access_restricted", &hardening.default_access_restricted);
        let administrator = current_process_acts_as_administrator();
        assert_default_access_restricted(administrator, "after hardening");

        let stop = Arc::new(AtomicBool::new(false));
        let (thread_after, thread_after_id) = parked_thread(&stop);

        // The thread is created inside the window, with the user's normal default list.
        let mut during = None;
        let mut child =
            spawn_in_open_window(&mut piped_role_command(test, PIPE_AND_SPAWN_ROLE), || {
                during = Some(parked_thread(&stop))
            })
            .unwrap();
        let (thread_during, thread_during_id) = during.unwrap();
        assert_default_access_restricted(administrator, "after a spawn");

        let missing = spawn_in_open_window(&mut Command::new("chaveiro-no-such-program"), || {});
        assert_eq!(missing.err().map(|error| error.kind()), Some(io::ErrorKind::NotFound));
        assert_default_access_restricted(administrator, "after a failed spawn");

        let _child_stdout = exchange_line(&mut child);

        let expected = expected_entries();
        // SAFETY: the pseudo handle of the current thread is always valid and has full
        // access, whatever the list says.
        let current_thread = unsafe { GetCurrentThread() };
        assert_eq!(object_entries(current_thread), expected, "(thread from before hardening)");
        assert_eq!(object_entries(thread_after.as_raw_handle()), expected, "(thread after)");
        assert_eq!(object_entries(thread_during.as_raw_handle()), expected, "(thread in window)");

        assert_daemon_work_still_succeeds();

        report_and_wait(&format!(
            "thread-before={thread_before} thread-after={thread_after_id} \
             thread-during={thread_during_id}"
        ));

        stop.store(true, Ordering::Release);
        for parked in [thread_after, thread_during] {
            parked.thread().unpark();
            parked.join().unwrap();
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success(), "(child spawned in the window): expected success");
    }

    /// A leaf keeps the restricted default list and never opens a window: with it in place a
    /// thread it starts is born restricted, with no sweep.
    fn run_leaf_child() {
        let hardening = crate::memory::harden_process(HardeningScope::Leaf);
        assert_common_measures(&hardening);
        assert_applied("default_access_restricted", &hardening.default_access_restricted);
        let administrator = current_process_acts_as_administrator();
        assert_default_access_restricted(administrator, "after hardening");

        // No state was kept, so there is no window to open: the work runs and the list stays.
        assert_eq!(with_open_window(|| 6 * 7).unwrap(), 42, "(work in a leaf)");
        assert_default_access_restricted(administrator, "after with_open_window");

        let stop = Arc::new(AtomicBool::new(false));
        let (thread_after, thread_after_id) = parked_thread(&stop);
        assert_eq!(
            object_entries(thread_after.as_raw_handle()),
            expected_entries(),
            "(thread started after hardening)"
        );
        report_and_wait(&format!("thread-after={thread_after_id}"));
        stop.store(true, Ordering::Release);
        thread_after.thread().unpark();
        thread_after.join().unwrap();
    }

    /// A child that is killed when its guard goes, so a failed assertion leaves no
    /// suspended process behind.
    struct KilledOnDrop(ChildProcess);

    impl Drop for KilledOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// The test binary listing its tests: ends at once, if it ever runs.
    fn list_request() -> ChildRequest {
        ChildRequest::new(std::env::current_exe().unwrap()).args(["--list"])
    }

    /// A hardened daemon starts a child that never runs, suspended before its first
    /// instruction, and reads its lists back. Since the child cannot have hardened itself,
    /// the lists it carries were given at creation.
    fn run_restricted_spawner() {
        let hardening = crate::memory::harden_process(HardeningScope::Daemon);
        assert_common_measures(&hardening);
        assert_applied("default_access_restricted", &hardening.default_access_restricted);
        let administrator = current_process_acts_as_administrator();

        // Pipes made inside the window are the user's, and the list is back afterwards.
        let pipe = with_open_window(io::pipe).unwrap();
        assert!(
            pipe.is_ok(),
            "(pipe in with_default_access): expected a pipe | received: {pipe:?}"
        );
        assert_default_access_restricted(administrator, "after the window");

        let (created, ()) = spawn_in_window(|| Ok((list_request(), ())), CREATE_SUSPENDED).unwrap();
        assert_eq!(
            object_entries(created.process.as_raw_handle()),
            expected_entries(),
            "(process list of a child started with spawn_restricted)"
        );
        assert_eq!(
            object_entries(created.thread.as_raw_handle()),
            expected_entries(),
            "(primary thread list of a child started with spawn_restricted)"
        );
        drop(KilledOnDrop(created.into()));

        // The one-step form: a pipe and a thread made while the list is the user's, and
        // still a child born restricted, with the thread swept afterwards.
        let stop = Arc::new(AtomicBool::new(false));
        let (created, (pipe, (thread_during, _))) = spawn_in_window(
            || Ok((list_request(), (io::pipe(), parked_thread(&stop)))),
            CREATE_SUSPENDED,
        )
        .unwrap();
        let (process_entries, first_thread, child_id) = (
            object_entries(created.process.as_raw_handle()),
            object_entries(created.thread.as_raw_handle()),
            created.id,
        );
        let mut child = KilledOnDrop(created.into());
        assert!(pipe.is_ok(), "(pipe made in prepare): expected a pipe | received: {pipe:?}");
        assert_eq!(
            object_entries(thread_during.as_raw_handle()),
            expected_entries(),
            "(thread made in prepare): expected it swept"
        );
        stop.store(true, Ordering::Release);
        thread_during.thread().unpark();
        thread_during.join().unwrap();
        let refused = spawn_restricted_after(|| {
            Err::<(ChildRequest, ()), _>(io::Error::other("(prepare): refused"))
        });
        assert_eq!(
            refused.err().map(|error| error.to_string()).as_deref(),
            Some("(prepare): refused")
        );
        assert_default_access_restricted(administrator, "after a refused prepare");

        let expected = expected_entries();
        // The handles `CreateProcess` returned have full access, whatever the list says.
        assert_eq!(
            process_entries, expected,
            "(process list of a child suspended since its creation)"
        );
        assert_eq!(
            first_thread, expected,
            "(primary thread list of a child suspended since its creation)"
        );
        let threads = thread_ids(child_id).unwrap();
        assert_eq!(threads.len(), 1, "(threads of a suspended child): expected only the first");
        // Reading a list takes READ_CONTROL, which the list withholds from the user: an
        // administrator can, anyone else cannot, and then the process list above is the proof.
        if administrator {
            let first = open_thread(threads[0], READ_CONTROL).unwrap();
            assert_eq!(
                object_entries(first.as_raw_handle()),
                expected,
                "(first thread list of a child suspended since its creation)"
            );
        }
        assert_default_access_restricted(administrator, "after a spawn");

        report_and_wait(&format!("grandchild={child_id} thread={}", threads[0]));

        // What the daemon keeps: it can wait for the child and end it.
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "(suspended child): expected it to be waiting to run"
        );
        child.0.kill().unwrap();
        let status = child.0.wait().unwrap();
        assert!(
            !status.success(),
            "(terminated child): expected a failure status | received: {status}"
        );
    }

    /// The entries of the default access list of this process's token, as SDDL.
    fn default_dacl_entries() -> String {
        let buffer = query_default_dacl().unwrap();
        // SAFETY: `buffer` holds the TOKEN_DEFAULT_DACL the system wrote, for which it is
        // aligned, and the list it points to lies inside the same buffer.
        let dacl = unsafe { (*buffer.as_ptr().cast::<TOKEN_DEFAULT_DACL>()).DefaultDacl };
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let raw: PSECURITY_DESCRIPTOR = (&raw mut descriptor).cast();
        // SAFETY: `raw` is a writable SECURITY_DESCRIPTOR; revision 1 is the only one.
        let initialised = unsafe { InitializeSecurityDescriptor(raw, 1) };
        assert_ne!(initialised, 0, "(InitializeSecurityDescriptor)");
        // SAFETY: `dacl` lives in `buffer`, which outlives the descriptor.
        let set = unsafe { SetSecurityDescriptorDacl(raw, 1, dacl, 0) };
        assert_ne!(set, 0, "(SetSecurityDescriptorDacl)");
        entries(&dacl_string(raw)).to_owned()
    }

    /// What the child started through the window reports about itself.
    #[derive(Debug)]
    struct BirthReport(BTreeMap<String, String>);

    impl BirthReport {
        /// Reads lines until the report line for `last`, collecting the report lines.
        fn read(reader: &mut impl BufRead, last: &str) -> Self {
            let mut lines = BTreeMap::new();
            loop {
                let mut line = String::new();
                assert_ne!(
                    reader.read_line(&mut line).unwrap(),
                    0,
                    "(child report): expected a line for {last} | received: {lines:?}"
                );
                if let Some((key, value)) = line
                    .trim_end()
                    .strip_prefix(REPORT_PREFIX)
                    .and_then(|rest| rest.split_once('='))
                {
                    lines.insert(key.to_owned(), value.to_owned());
                    if key == last {
                        return Self(lines);
                    }
                }
            }
        }

        fn get(&self, key: &str) -> &str {
            self.0.get(key).unwrap_or_else(|| {
                panic!("(child report): expected {key} | received: {:?}", self.0)
            })
        }
    }

    /// Reports what the child can see of how it was born, one `chaveiro-report:key=value`
    /// line each, then echoes the line it reads from its standard input.
    fn report_birth() {
        let name = std::env::var(STRAY_NAME_VARIABLE).unwrap();
        let stray: usize = std::env::var(STRAY_VALUE_VARIABLE).unwrap().parse().unwrap();
        let mut stdout = io::stdout();
        let mut say = |key: &str, value: &str| {
            stdout.write_all(format!("\n{REPORT_PREFIX}{key}={value}\n").as_bytes()).unwrap();
            stdout.flush().unwrap();
        };
        say("default", &default_dacl_entries());
        say("stray", stray_handle_verdict(&name, stray));
        let arguments: Vec<String> = std::env::args().skip(1 + LIBTEST_ARGUMENTS).collect();
        say("arguments", &format!("{arguments:?}"));
        say("variable", &std::env::var(EXTRA_VARIABLE).unwrap_or_default());
        let mut line = String::new();
        io::stdin().read_line(&mut line).unwrap();
        say("stdin", line.trim_end());
    }

    /// Whether `stray`, a handle value of the parent's, names the parent's event in this
    /// process: the same object as the event opened here by name.
    ///
    /// A value that is no handle here, or one for another object, is "not inherited". The
    /// value could also be the one a new handle gets, so handles are opened until one
    /// differs from it, and the ones that took the value are closed before the two are
    /// compared: left open, such a handle is this process's own to the event under the
    /// parent's value, and would read as inherited.
    fn stray_handle_verdict(event_name: &str, stray: usize) -> &'static str {
        let name = wide(event_name);
        let stray: HANDLE = ptr::with_exposed_provenance_mut(stray);
        let mut opened: Vec<OwnedHandle> = Vec::new();
        let own = loop {
            // SAFETY: `name` is NUL-terminated; the result is checked before use.
            let handle = unsafe { OpenEventW(PROCESS_SYNCHRONIZE, 0, name.as_ptr()) };
            assert!(
                !handle.is_null(),
                "(OpenEventW({event_name})): {}",
                io::Error::last_os_error()
            );
            // SAFETY: the call succeeded, so `handle` is open and this code owns it.
            opened.push(unsafe { OwnedHandle::from_raw_handle(handle) });
            if handle != stray {
                break handle;
            }
        };
        opened.retain(|handle| handle.as_raw_handle() == own);
        // A child born with strict handle checks ends when it uses a value that is no
        // handle, so the table says first whether the value is one here.
        if !crate::handle_table::is_open_in_this_process(stray.addr()) {
            return "not inherited";
        }
        // SAFETY: both are open handles of this process.
        if unsafe { CompareObjectHandles(own, stray) } != 0 { "inherited" } else { "not inherited" }
    }

    /// The parent's value is free in this process and the next handle opened takes it:
    /// what a child sees when its own first handle to the event lands on that number.
    #[test]
    fn a_value_this_process_gives_its_own_handle_is_not_an_inherited_one() {
        let event_name = format!("Local\\chaveiro-test-verdict-{}", std::process::id());
        let name = wide(&event_name);
        // SAFETY: the NUL-terminated name outlives the call; no security attributes.
        let created = unsafe { CreateEventW(ptr::null(), 1, 0, name.as_ptr()) };
        assert!(!created.is_null(), "(CreateEventW): {}", io::Error::last_os_error());
        // SAFETY: the call succeeded, so `created` is open and this code owns it.
        let _event = unsafe { OwnedHandle::from_raw_handle(created) };

        // Tried several times: another thread of the test run may take the freed value
        // first, and then the case under test did not come up.
        let open_and_close = || {
            // SAFETY: the NUL-terminated name outlives the call; the result is checked.
            let handle = unsafe { OpenEventW(PROCESS_SYNCHRONIZE, 0, name.as_ptr()) };
            assert!(!handle.is_null(), "(OpenEventW): {}", io::Error::last_os_error());
            let value = handle.expose_provenance();
            // SAFETY: `handle` is open and owned here; dropping it frees its value.
            drop(unsafe { OwnedHandle::from_raw_handle(handle) });
            value
        };
        let mut reused = 0;
        for _ in 0..50 {
            let freed = open_and_close();
            // The value came out twice in a row: the verdict's first handle gets it too.
            if open_and_close() != freed {
                continue;
            }
            reused += 1;
            assert_eq!(
                stray_handle_verdict(&event_name, freed),
                "not inherited",
                "(handle value {freed:#x}, closed here before the check): expected not inherited"
            );
        }
        assert!(
            reused > 0,
            "(freed handle value): expected the system to give it out again in 50 tries"
        );
    }

    /// A hardened daemon starts a child with `spawn_restricted_after` and checks, from the
    /// full-access handles it gets and from what the child reports, how the child was born:
    /// the lists on its process and primary thread are the restricted ones, its token has
    /// the user's normal default list, only its three standard handles came across, and
    /// its arguments and variables arrived whole.
    fn run_birth_spawner(test: &str) {
        let normal_default = default_dacl_entries();
        let hardening = crate::memory::harden_process(HardeningScope::Daemon);
        assert_common_measures(&hardening);
        assert_applied("default_access_restricted", &hardening.default_access_restricted);
        let restricted = expected_entries();
        assert_ne!(
            normal_default, restricted,
            "(default list before hardening): expected the user's normal list to differ from the restricted one"
        );

        // An inheritable handle `std::process::Command` would hand to any child: the
        // control for the handle list of the real spawn.
        let event_name = format!("Local\\chaveiro-test-stray-{}", std::process::id());
        let event_name_wide = wide(&event_name);
        let inheritable = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: ptr::null_mut(),
            bInheritHandle: 1,
        };
        // In the window, so the event has the normal list and the child may open it.
        let stray = with_open_window(|| {
            // SAFETY: `inheritable` and the NUL-terminated name outlive the call.
            let handle =
                unsafe { CreateEventW(&raw const inheritable, 1, 0, event_name_wide.as_ptr()) };
            assert!(!handle.is_null(), "(CreateEventW): {}", io::Error::last_os_error());
            // SAFETY: the call succeeded, so `handle` is open and this code owns it.
            unsafe { OwnedHandle::from_raw_handle(handle) }
        })
        .unwrap();

        let environment = [
            (HARDENED_CHILD_VARIABLE.to_owned(), BIRTH_REPORT_ROLE.to_owned()),
            (STRAY_NAME_VARIABLE.to_owned(), event_name.clone()),
            (
                STRAY_VALUE_VARIABLE.to_owned(),
                stray.as_raw_handle().expose_provenance().to_string(),
            ),
            (EXTRA_VARIABLE.to_owned(), EXTRA_VALUE.to_owned()),
        ];
        let libtest = hardened_child_command(module_path!(), test);
        let arguments: Vec<OsString> = libtest.get_args().map(OsString::from).collect();
        assert_eq!(
            arguments.len(),
            LIBTEST_ARGUMENTS,
            "(libtest arguments): expected {LIBTEST_ARGUMENTS} | received: {arguments:?}"
        );

        let (created, (input, output)) = spawn_in_window(
            || {
                let ((child_input, input), (output, child_output)) = (io::pipe()?, io::pipe()?);
                let request = ChildRequest::new(std::env::current_exe().unwrap())
                    .args(&arguments)
                    .args(TRICKY_ARGUMENTS)
                    .envs(environment.clone())
                    .stdin(child_input)
                    .stdout(child_output)
                    .stderr(ChildStdio::inherit());
                Ok((request, (input, output)))
            },
            0,
        )
        .unwrap();

        // (1) The lists on the process and the primary thread, from the handles that
        // were returned with full access.
        assert_eq!(
            object_entries(created.process.as_raw_handle()),
            restricted,
            "(process list of the child)"
        );
        assert_eq!(
            object_entries(created.thread.as_raw_handle()),
            restricted,
            "(primary thread list of the child)"
        );
        assert_default_access_restricted(
            current_process_acts_as_administrator(),
            "after the spawn",
        );

        let mut input = input;
        input.write_all(b"ping\n").unwrap();
        // Kept until the child ends: its test harness still prints after the report, and a
        // closed pipe would fail it.
        let mut output = BufReader::new(output);
        let report = BirthReport::read(&mut output, "stdin");
        // (2) The child's token starts with the user's normal list.
        assert_eq!(
            report.get("default"),
            normal_default,
            "(child default list): expected the user's normal list | received: {} (restricted would be {restricted})",
            report.get("default")
        );
        // (3) Only the three standard handles came across.
        assert_eq!(
            report.get("stray"),
            "not inherited",
            "(inheritable handle of the daemon in the child): expected not inherited"
        );
        // (4) Arguments and variables arrived as given; the standard input worked.
        let expected_arguments: Vec<&str> = TRICKY_ARGUMENTS.to_vec();
        assert_eq!(report.get("arguments"), format!("{expected_arguments:?}"), "(child arguments)");
        assert_eq!(report.get("variable"), EXTRA_VALUE, "(child variable {EXTRA_VARIABLE})");
        assert_eq!(report.get("stdin"), "ping", "(child standard input)");
        drop(input);
        let mut child = KilledOnDrop(created.into());
        let status = child.0.wait().unwrap();
        assert!(status.success(), "(child): expected success | received: {status}");
        drop(output);

        // The control: a plain `Command` child inherits that same handle, so the check
        // above is able to fail.
        let mut control = libtest;
        control
            .args(TRICKY_ARGUMENTS)
            .envs(environment)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut control = with_open_window(|| control.spawn()).unwrap().unwrap();
        let mut control_stdin = control.stdin.take().unwrap();
        control_stdin.write_all(b"ping\n").unwrap();
        let mut control_output = BufReader::new(control.stdout.take().unwrap());
        let control_report = BirthReport::read(&mut control_output, "stdin");
        assert_eq!(
            control_report.get("stray"),
            "inherited",
            "(control child started with Command): expected the inheritable handle to arrive"
        );
        drop(control_stdin);
        let control_status = control.wait().unwrap();
        assert!(
            control_status.success(),
            "(control child): expected success | received: {control_status}"
        );
        drop(control_output);

        report_and_wait("birth-checked");
    }

    /// Restricts this process and its threads, then checks that its token's default list
    /// is the one it started with, which the restarted agent is born with.
    fn run_restart_launcher() {
        let stop = Arc::new(AtomicBool::new(false));
        let (parked, parked_id) = parked_thread(&stop);
        let default_before = default_dacl_entries();

        restrict_process_and_threads(&restricted_descriptor().unwrap()).unwrap();

        let expected = expected_entries();
        assert_eq!(
            default_dacl_entries(),
            default_before,
            "(token default list after restricting the process): expected it unchanged"
        );
        assert_eq!(object_entries(parked.as_raw_handle()), expected, "(thread started before)");
        report_and_wait(&format!("thread-before={parked_id}"));
        stop.store(true, Ordering::Release);
        parked.thread().unpark();
        parked.join().unwrap();
    }

    /// Runs this test binary's role, if it is a re-executed child. Returns true if it was.
    fn played_child_role(test: &str) -> bool {
        match hardened_child_role().as_deref() {
            Some(DAEMON_ROLE) => run_daemon_child(test),
            Some(LEAF_ROLE) => run_leaf_child(),
            Some(BIRTH_SPAWNER_ROLE) => run_birth_spawner(test),
            Some(BIRTH_REPORT_ROLE) => report_birth(),
            Some(RESTART_LAUNCHER_ROLE) => run_restart_launcher(),
            Some(RESTRICTED_SPAWNER_ROLE) => run_restricted_spawner(),
            Some(ECHO_ROLE) => echo_one_line(),
            Some(PIPE_AND_SPAWN_ROLE) => pipe_and_spawn_then_echo(test),
            Some(other) => panic!("(child role): expected a known role | received: {other}"),
            None => return false,
        }
        true
    }

    /// Starts this test as a child in `role`, waits for its ready line, lets `probe` look at
    /// it, then lets it finish and checks it passed.
    fn probe_hardened_child(test: &str, role: &str, probe: impl FnOnce(&Child, &str)) {
        let mut command = piped_role_command(test, role);
        let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut seen = String::new();
        loop {
            let mut line = String::new();
            if stdout.read_line(&mut line).unwrap() == 0 {
                // The child ended without getting ready; its own failure says why.
                let mut output = child.wait_with_output().unwrap();
                output.stdout = seen.into_bytes();
                assert_child_test_passed(&output);
                panic!("(child): expected {READY_MARKER} before exiting | received: a pass");
            }
            seen.push_str(&line);
            if line.contains(READY_MARKER) {
                break;
            }
        }
        probe(&child, &seen);
        drop(child.stdin.take());
        let mut rest = Vec::new();
        stdout.read_to_end(&mut rest).unwrap();
        let mut output = child.wait_with_output().unwrap();
        output.stdout = [seen.into_bytes(), rest].concat();
        assert_child_test_passed(&output);
    }

    /// Asserts that `result` is refused to a token without Administrators and granted to
    /// one with it, which the restricted list gives full access.
    fn assert_refused_unless_administrator(probe: &str, result: Result<OwnedHandle, i32>) {
        if current_process_acts_as_administrator() {
            assert!(
                result.is_ok(),
                "({probe}, as administrator): expected a handle | received: {result:?}"
            );
        } else {
            assert_eq!(
                result.err(),
                Some(ERROR_ACCESS_DENIED as i32),
                "({probe}, as the same user): expected ERROR_ACCESS_DENIED"
            );
        }
    }

    #[test]
    fn daemon_hardened_child_refuses_its_user_and_still_works() {
        const NAME: &str = "daemon_hardened_child_refuses_its_user_and_still_works";
        if played_child_role(NAME) {
            return;
        }
        probe_hardened_child(NAME, DAEMON_ROLE, |child, report| {
            // The handle from process creation has full access, whatever the list says.
            assert_eq!(object_entries(child.as_raw_handle()), expected_entries(), "(child list)");
            let limited = open_process(child.id(), PROCESS_QUERY_LIMITED_INFORMATION);
            assert!(limited.is_ok(), "(OpenProcess(QUERY_LIMITED)): received {limited:?}");
            assert_refused_unless_administrator(
                "OpenProcess(VM_READ)",
                open_process(child.id(), PROCESS_VM_READ),
            );
            for key in ["thread-before=", "thread-after=", "thread-during="] {
                let id: u32 = value_after(report, key).parse().unwrap();
                assert_refused_unless_administrator(
                    &format!("OpenThread(takeover) on {key}{id}"),
                    open_thread(id, THREAD_TAKEOVER),
                );
            }
        });
    }

    /// The first process of a restart: its process and threads refuse its user, while the
    /// token's default list, which the restarted agent inherits, stays normal.
    #[test]
    fn a_restart_launcher_restricts_its_process_and_threads_but_not_its_token() {
        const NAME: &str = "a_restart_launcher_restricts_its_process_and_threads_but_not_its_token";
        if played_child_role(NAME) {
            return;
        }
        probe_hardened_child(NAME, RESTART_LAUNCHER_ROLE, |child, report| {
            assert_eq!(object_entries(child.as_raw_handle()), expected_entries(), "(process list)");
            assert_refused_unless_administrator(
                "OpenProcess(VM_READ)",
                open_process(child.id(), PROCESS_VM_READ),
            );
            let id: u32 = value_after(report, "thread-before=").parse().unwrap();
            assert_refused_unless_administrator(
                &format!("OpenThread(takeover) on thread {id}"),
                open_thread(id, THREAD_TAKEOVER),
            );
        });
    }

    /// What the unelevated dialog needs (issue 18): a child of the hardened daemon has the
    /// restricted lists on its process and primary thread from creation, while its token
    /// starts with the user's normal default list, as any program of the user's does.
    #[test]
    fn child_of_the_daemon_is_born_restricted_with_the_normal_default_list_and_three_handles() {
        const NAME: &str =
            "child_of_the_daemon_is_born_restricted_with_the_normal_default_list_and_three_handles";
        if played_child_role(NAME) {
            return;
        }
        probe_hardened_child(NAME, BIRTH_SPAWNER_ROLE, |_spawner, _report| {});
    }

    #[test]
    fn leaf_hardened_child_keeps_the_restricted_default_and_refuses_its_user() {
        const NAME: &str = "leaf_hardened_child_keeps_the_restricted_default_and_refuses_its_user";
        if played_child_role(NAME) {
            return;
        }
        probe_hardened_child(NAME, LEAF_ROLE, |child, report| {
            assert_refused_unless_administrator(
                "OpenProcess(VM_READ)",
                open_process(child.id(), PROCESS_VM_READ),
            );
            let id: u32 = value_after(report, "thread-after=").parse().unwrap();
            assert_refused_unless_administrator(
                &format!("OpenThread(takeover) on thread-after={id}"),
                open_thread(id, THREAD_TAKEOVER),
            );
        });
    }

    /// The child is born with the restricted lists, which the spawner proves by reading
    /// them off the suspended child. Here, from a process that holds no handle to it,
    /// the user is refused what the lists withhold.
    ///
    /// An administrator holds every right whatever the list says, so the refusal is
    /// asserted only for a token that does not act as one. The lists themselves are
    /// compared in the spawner, which reads them with the handle `spawn` returned, so this
    /// test checks the list whoever runs it. Run it from a non-elevated shell to see the
    /// refusals themselves.
    #[test]
    fn child_started_restricted_is_refused_to_its_user_from_its_first_instant() {
        const NAME: &str = "child_started_restricted_is_refused_to_its_user_from_its_first_instant";
        if played_child_role(NAME) {
            return;
        }
        probe_hardened_child(NAME, RESTRICTED_SPAWNER_ROLE, |_spawner, report| {
            let grandchild: u32 = value_after(report, "grandchild=").parse().unwrap();
            let thread: u32 = value_after(report, "thread=").parse().unwrap();
            let limited = open_process(grandchild, PROCESS_QUERY_LIMITED_INFORMATION);
            assert!(limited.is_ok(), "(OpenProcess(QUERY_LIMITED)): received {limited:?}");
            let waitable = open_process(grandchild, PROCESS_SYNCHRONIZE | PROCESS_TERMINATE);
            assert!(
                waitable.is_ok(),
                "(OpenProcess(SYNCHRONIZE | TERMINATE)): received {waitable:?}"
            );
            for (name, right) in PROCESS_TAKEOVER {
                assert_refused_unless_administrator(
                    &format!("OpenProcess({name}) on the restricted child"),
                    open_process(grandchild, right),
                );
            }
            assert_refused_unless_administrator(
                "OpenThread(takeover) on the first thread of the restricted child",
                open_thread(thread, THREAD_TAKEOVER),
            );
        });
    }

    #[test]
    fn restricted_list_gives_the_user_none_of_the_takeover_rights() {
        for (name, right) in PROCESS_TAKEOVER {
            assert_eq!(
                OWNER_ACCESS & right,
                0,
                "(OWNER_ACCESS): expected no {name} for the user and the owner | received: allowed"
            );
        }
    }

    #[test]
    fn page_size_is_a_power_of_two() {
        let size = page_size();
        assert!(size.is_power_of_two(), "(page size): expected a power of two | received: {size}");
    }

    #[test]
    fn unpinning_a_page_that_was_never_pinned_fails() {
        // On this thread's stack, so no other test can have pinned the same page.
        let buffer = [0_u8; 16];
        let start = std::hint::black_box(&buffer).as_ptr().expose_provenance();
        let error = unpin_pages(start - start % page_size(), page_size()).unwrap_err();
        assert!(error.to_string().starts_with("(VirtualUnlock)"), "received: {error}");
    }

    #[test]
    fn restricted_access_sddl_limits_the_user_and_the_owner() {
        let sddl = restricted_access_sddl("S-1-5-21-1-2-3-1001");
        assert_eq!(
            sddl,
            "D:P(A;;0x1fffff;;;SY)(A;;0x1fffff;;;BA)(A;;0x101001;;;S-1-5-21-1-2-3-1001)(A;;0x101001;;;OW)"
        );
        // The system accepts it and the list is present.
        assert!(SecurityDescriptor::from_sddl(&sddl).unwrap().dacl().is_ok());
    }

    #[test]
    fn this_process_has_at_least_the_current_thread() {
        // SAFETY: takes no arguments and cannot fail.
        let process_id = unsafe { GetCurrentProcessId() };
        let thread_id = current_thread_id();
        let ids = thread_ids(process_id).unwrap();
        assert!(ids.contains(&thread_id), "(thread ids): expected {thread_id} | received: {ids:?}");
    }

    #[test]
    fn own_threads_include_this_thread_and_a_parked_one() {
        // Started and parked, so this process has a second thread for the whole walk.
        let (started, helper_id) = mpsc::channel();
        let (release, parked) = mpsc::channel::<()>();
        let helper = thread::spawn(move || {
            started.send(current_thread_id()).unwrap();
            parked.recv()
        });
        let helper_id = helper_id.recv().unwrap();
        let mut walked = Vec::new();
        let mut fell_back = false;
        let walk = walk_threads_or_fall_back(
            next_own_thread,
            |thread: &OwnedHandle| {
                // SAFETY: `thread` is an open handle to a thread of this unhardened process.
                walked.push(unsafe { GetThreadId(thread.as_raw_handle()) });
                Ok(())
            },
            || {
                fell_back = true;
                Ok(())
            },
        );
        release.send(()).unwrap();
        helper.join().unwrap().unwrap();

        walk.unwrap();
        assert!(!fell_back, "(own threads): expected the walk to finish without the fallback");
        for expected in [current_thread_id(), helper_id] {
            assert!(
                walked.contains(&expected),
                "(own threads): expected thread {expected} among them | received: {walked:?}"
            );
        }
    }

    /// `NTSTATUS` STATUS_ACCESS_DENIED.
    const FAKE_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;

    /// A thread list for the walk: hands out `threads` in order, then fails with
    /// `failure` if one is given, else reports the end.
    struct FakeThreadWalk {
        threads: Vec<u32>,
        failure: Option<i32>,
    }

    impl FakeThreadWalk {
        fn next(&self, previous: Option<&u32>) -> Result<Option<u32>, i32> {
            let position = previous
                .map_or(0, |id| self.threads.iter().position(|thread| thread == id).unwrap() + 1);
            match (self.threads.get(position), self.failure) {
                (Some(&thread), _) => Ok(Some(thread)),
                (None, Some(status)) => Err(status),
                (None, None) => Ok(None),
            }
        }
    }

    #[test]
    fn a_walk_refused_midway_falls_back_to_the_snapshot_sweep() {
        let walk = FakeThreadWalk { threads: vec![7, 8], failure: Some(FAKE_ACCESS_DENIED) };
        let mut visited = Vec::new();
        let mut fell_back = 0;
        let result = walk_threads_or_fall_back(
            |previous| walk.next(previous),
            |thread: &u32| {
                visited.push(*thread);
                Ok(())
            },
            || {
                fell_back += 1;
                Ok(())
            },
        );
        assert!(result.is_ok(), "(walk refused): expected the fallback's result | {result:?}");
        assert_eq!(
            (visited, fell_back),
            (vec![7, 8], 1),
            "(walk refused after two threads): expected (threads visited, fallbacks run)"
        );
    }

    #[test]
    fn a_walk_that_reaches_the_end_runs_no_fallback() {
        let walk = FakeThreadWalk { threads: vec![7, 8], failure: None };
        let mut fell_back = false;
        let result = walk_threads_or_fall_back(
            |previous| walk.next(previous),
            |_: &u32| Ok(()),
            || {
                fell_back = true;
                Ok(())
            },
        );
        assert!(result.is_ok() && !fell_back, "(whole walk): expected Ok without the fallback");
    }

    #[test]
    fn snapshot_sweep_restricts_this_process_threads() {
        let descriptor =
            SecurityDescriptor::from_sddl(&format!("D:(A;;{FULL_ACCESS:#x};;;WD)")).unwrap();
        let swept = restrict_threads_from_snapshot(&descriptor);
        assert!(swept.is_ok(), "(snapshot sweep, full-access list): expected Ok | {swept:?}");
    }

    #[test]
    fn default_dacl_query_returns_a_structure() {
        let buffer = query_default_dacl().unwrap();
        assert!(buffer.len() * 8 >= size_of::<TOKEN_DEFAULT_DACL>(), "(buffer): too short");
    }
}
