// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows: starting a child with `CreateProcessW`, for what `std::process::Command` cannot
//! do. The child gets an explicit security descriptor on its process object and its primary
//! thread, and inherits exactly its three standard handles.
//!
//! API details follow Microsoft's documentation of `CreateProcessW`,
//! `InitializeProcThreadAttributeList` and `UpdateProcThreadAttribute`.

#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::ExitStatusExt;
use std::process::ExitStatus;
use std::ptr;

use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{ChildKind, ChildProcess, ChildRequest, StdioSource};
use crate::mitigation::Policies;
use crate::win32::{SecurityDescriptor, last_error};

/// A console program the daemon starts must not flash a console window before its own.
pub(crate) const NO_CONSOLE_WINDOW: u32 = CREATE_NO_WINDOW;

/// What `CreateProcessW` returns: the two handles, both with full access whatever the
/// child's lists say, and the process id.
pub(crate) struct CreatedProcess {
    pub(crate) process: OwnedHandle,
    /// The primary thread. [`ChildProcess`] closes it; a test reads its list first.
    pub(crate) thread: OwnedHandle,
    pub(crate) id: u32,
}

/// The process of a [`CreatedProcess`], which std has no `Child` for.
#[derive(Debug)]
pub(crate) struct CreatedChild {
    process: OwnedHandle,
    id: u32,
}

impl From<CreatedProcess> for ChildProcess {
    fn from(created: CreatedProcess) -> Self {
        let CreatedProcess { process, thread, id } = created;
        drop(thread);
        Self(ChildKind::Created(CreatedChild { process, id }))
    }
}

impl CreatedChild {
    pub(crate) const fn id(&self) -> u32 {
        self.id
    }

    pub(crate) fn kill(&mut self) -> io::Result<()> {
        // SAFETY: the handle is open and was created with full access.
        if unsafe { TerminateProcess(self.process.as_raw_handle(), 1) } != 0 {
            return Ok(());
        }
        let error = last_error("TerminateProcess");
        // As `std` does: ending a process that ended already is not an error.
        match self.try_wait() {
            Ok(Some(_)) => Ok(()),
            _ => Err(error),
        }
    }

    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        // SAFETY: the handle is open and was created with SYNCHRONIZE.
        if unsafe { WaitForSingleObject(self.process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
            return Err(last_error("WaitForSingleObject"));
        }
        self.exit_status()
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        // SAFETY: as in `wait`.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => self.exit_status().map(Some),
            WAIT_TIMEOUT => Ok(None),
            _ => Err(last_error("WaitForSingleObject")),
        }
    }

    fn exit_status(&self) -> io::Result<ExitStatus> {
        let mut code = 0_u32;
        // SAFETY: the handle is open with PROCESS_QUERY_LIMITED_INFORMATION at least, and
        // `code` is writable.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) } == 0 {
            return Err(last_error("GetExitCodeProcess"));
        }
        Ok(ExitStatus::from_raw(code))
    }
}

/// Creates the child `request` describes.
///
/// With a `descriptor`, it is the security descriptor of the child's process object and of
/// its primary thread, set at creation, so no program can open either with more access
/// than it grants, not even for an instant. Without one, both take the default list of the
/// creator's token, as with `std`.
///
/// Of the handles this process holds open and inheritable, only the three standard
/// streams are inherited, through `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
///
/// The child is born with `policies` (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`).
pub(crate) fn create_process(
    request: &ChildRequest,
    descriptor: Option<&SecurityDescriptor>,
    extra_flags: u32,
    policies: Policies,
) -> io::Result<CreatedProcess> {
    let application = wide_checked(request.program.as_os_str(), "program")?;
    let mut command_line = command_line(&request.program, &request.arguments)?;
    let environment = environment_block(&request.environment)?;

    // Each stream is an inheritable duplicate: the originals are not inheritable, and
    // what they are stays as it was. They close when this function returns.
    let streams = [
        inheritable_stream(&request.stdin.0, STD_INPUT_HANDLE)?,
        inheritable_stream(&request.stdout.0, STD_OUTPUT_HANDLE)?,
        inheritable_stream(&request.stderr.0, STD_ERROR_HANDLE)?,
    ];
    let raw = |stream: &Option<OwnedHandle>| {
        stream.as_ref().map_or(ptr::null_mut(), |s| s.as_raw_handle())
    };
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = raw(&streams[0]);
    startup.StartupInfo.hStdOutput = raw(&streams[1]);
    startup.StartupInfo.hStdError = raw(&streams[2]);

    // A stream this process does not have (no handle) has nothing to inherit.
    let inherited: Vec<HANDLE> = streams.iter().flatten().map(AsRawHandle::as_raw_handle).collect();
    let inherit = !inherited.is_empty();
    let attribute_list = if !inherit && policies == Policies::NONE {
        None
    } else {
        Some(AttributeList::new(inherited, policies.creation_value())?)
    };
    let mut flags = CREATE_UNICODE_ENVIRONMENT | NO_CONSOLE_WINDOW | extra_flags;
    if let Some(list) = &attribute_list {
        startup.lpAttributeList = list.as_raw();
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    } else {
        startup.StartupInfo.cb = size_of::<STARTUPINFOW>() as u32;
    }

    // Inheritance is on only for the handles in the list; without a list there is none.
    let attributes = descriptor.map(|descriptor| SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.as_raw(),
        bInheritHandle: 0,
    });
    let attributes = attributes.as_ref().map_or(ptr::null(), ptr::from_ref);
    let mut created = PROCESS_INFORMATION::default();
    // SAFETY: `application` and `command_line` are NUL-terminated and the latter is
    // writable, as `CreateProcessW` requires; `environment` is a double-NUL-terminated
    // Unicode block, which `CREATE_UNICODE_ENVIRONMENT` announces; the attribute list and
    // the handles it names, owned by `streams`, outlive the call; `attributes` is null or
    // points at a descriptor `descriptor` keeps alive; `startup` is a STARTUPINFOEXW
    // whose size and flag say so, or a plain STARTUPINFOW prefix; `created` is writable.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            command_line.as_mut_ptr(),
            attributes,
            attributes,
            i32::from(inherit),
            flags,
            environment.as_ptr().cast(),
            ptr::null(),
            ptr::from_ref(&startup).cast(),
            &raw mut created,
        )
    };
    if ok == 0 {
        return Err(last_error(&format!("CreateProcessW({})", request.program.display())));
    }
    drop(attribute_list);
    // SAFETY: the call succeeded, so both handles are open and this code owns them.
    let process = unsafe { OwnedHandle::from_raw_handle(created.hProcess) };
    // SAFETY: as above.
    let thread = unsafe { OwnedHandle::from_raw_handle(created.hThread) };
    Ok(CreatedProcess { process, thread, id: created.dwProcessId })
}

/// An inheritable handle for `source`, which the caller closes: a duplicate of the stream
/// this process has, of the handle given, or a new handle to the null device.
/// `None` is a standard stream this process does not have.
fn inheritable_stream(
    source: &StdioSource,
    standard: STD_HANDLE,
) -> io::Result<Option<OwnedHandle>> {
    match source {
        StdioSource::Null => {
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: 1,
            };
            let name = crate::win32::wide("NUL");
            // SAFETY: `name` is NUL-terminated and `attributes` outlives the call.
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &raw const attributes,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(last_error("CreateFileW(NUL)"));
            }
            // SAFETY: the call succeeded, so `handle` is open and this code owns it.
            Ok(Some(unsafe { OwnedHandle::from_raw_handle(handle) }))
        }
        StdioSource::Inherit => {
            // SAFETY: `GetStdHandle` only reads the process's table of standard handles.
            let handle = unsafe { GetStdHandle(standard) };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Ok(None);
            }
            duplicate_inheritable(handle).map(Some)
        }
        StdioSource::Owned(owned) => duplicate_inheritable(owned.as_raw_handle()).map(Some),
    }
}

fn duplicate_inheritable(source: HANDLE) -> io::Result<OwnedHandle> {
    // SAFETY: the pseudo handle of the current process is always valid.
    let process = unsafe { GetCurrentProcess() };
    let mut duplicate: HANDLE = ptr::null_mut();
    // SAFETY: `source` is an open handle of this process; `duplicate` is a writable slot.
    let ok = unsafe {
        DuplicateHandle(process, source, process, &raw mut duplicate, 0, 1, DUPLICATE_SAME_ACCESS)
    };
    if ok == 0 {
        return Err(last_error("DuplicateHandle(inheritable)"));
    }
    // SAFETY: the call succeeded, so `duplicate` is open and this code owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(duplicate) })
}

/// An attribute list with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` and
/// `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`, each when it has something to say, deleted on
/// drop. It keeps the values because an attribute must stay valid until the list is
/// deleted.
struct AttributeList {
    /// u64 elements give the alignment the opaque list wants.
    buffer: Vec<u64>,
    handles: Box<[HANDLE]>,
    policies: Box<u64>,
}

impl AttributeList {
    fn new(handles: Vec<HANDLE>, policies: u64) -> io::Result<Self> {
        let count = u32::from(!handles.is_empty()) + u32::from(policies != 0);
        let mut size = 0_usize;
        // SAFETY: a null list asks for the size; the call fails by design with
        // ERROR_INSUFFICIENT_BUFFER, which is checked.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &raw mut size) };
        let error = io::Error::last_os_error();
        if size == 0 || error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) {
            return Err(io::Error::new(
                error.kind(),
                format!(
                    "(InitializeProcThreadAttributeList): expected the size | received: {error}"
                ),
            ));
        }
        let mut buffer = vec![0_u64; size.div_ceil(8)];
        let list: LPPROC_THREAD_ATTRIBUTE_LIST = buffer.as_mut_ptr().cast();
        // SAFETY: `buffer` is writable for `size` bytes, as the first call asked.
        if unsafe { InitializeProcThreadAttributeList(list, count, 0, &raw mut size) } == 0 {
            return Err(last_error("InitializeProcThreadAttributeList"));
        }
        // From here the list is initialised, and dropping `self` deletes it.
        let handles = handles.into_boxed_slice();
        let this = Self { buffer, handles, policies: Box::new(policies) };
        if !this.handles.is_empty() {
            // SAFETY: the list is initialised; `handles` is a slice of open inheritable
            // handles that `this` keeps alive and in place until the list is deleted.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    this.as_raw(),
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    this.handles.as_ptr().cast(),
                    size_of_val(&*this.handles),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(last_error("UpdateProcThreadAttribute(HANDLE_LIST)"));
            }
        }
        if *this.policies != 0 {
            // SAFETY: as above; the 64-bit policy word stays boxed in `this`.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    this.as_raw(),
                    0,
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
                    ptr::from_ref::<u64>(&this.policies).cast(),
                    size_of::<u64>(),
                    ptr::null_mut(),
                    ptr::null(),
                )
            };
            if ok == 0 {
                return Err(last_error("UpdateProcThreadAttribute(MITIGATION_POLICY)"));
            }
        }
        Ok(this)
    }

    fn as_raw(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_ptr().cast_mut().cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        // SAFETY: the list was initialised in `new` and is deleted once.
        unsafe { DeleteProcThreadAttributeList(self.as_raw()) };
    }
}

/// `text` as UTF-16 without a NUL, refusing one with a NUL inside: the system would cut the
/// string there and run something else than was asked.
fn checked_units(text: &OsStr, what: &str) -> io::Result<Vec<u16>> {
    let units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("({what}): expected text without NUL | received: {text:?}"),
        ));
    }
    Ok(units)
}

/// [`checked_units`] with the closing NUL a system call reads up to.
fn wide_checked(text: &OsStr, what: &str) -> io::Result<Vec<u16>> {
    let mut units = checked_units(text, what)?;
    units.push(0);
    Ok(units)
}

/// The command line `program` and `arguments` make, in the form `CommandLineToArgvW` and
/// the C runtime split back into the same arguments, NUL-terminated.
fn command_line(program: &std::path::Path, arguments: &[OsString]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    // The program is quoted whole and never escaped: a path has no quote, and the parser
    // reads the first word up to the next quote without backslash rules.
    line.push(u16::from(b'"'));
    line.extend(checked_units(program.as_os_str(), "program")?);
    line.push(u16::from(b'"'));
    for argument in arguments {
        line.push(u16::from(b' '));
        append_quoted(&mut line, &checked_units(argument, "argument")?);
    }
    line.push(0);
    Ok(line)
}

/// Appends `argument` as one argument of a command line.
///
/// The rules of `CommandLineToArgvW` (and the C runtime) for an argument in double quotes:
/// backslashes are literal unless they come right before a quote; a run of them before a
/// quote counts double, and the quote itself is then `\"`. A run at the end of the
/// argument is doubled as well, so it does not escape the closing quote. An argument
/// that is empty or has a space, a tab or a quote must be quoted; others are as they are.
fn append_quoted(line: &mut Vec<u16>, argument: &[u16]) {
    const BACKSLASH: u16 = b'\\' as u16;
    const QUOTE: u16 = b'"' as u16;
    let plain = !argument.is_empty()
        && !argument
            .iter()
            .any(|&unit| unit == u16::from(b' ') || unit == u16::from(b'\t') || unit == QUOTE);
    if plain {
        line.extend(argument);
        return;
    }
    line.push(QUOTE);
    let mut backslashes = 0_usize;
    for &unit in argument {
        match unit {
            BACKSLASH => backslashes += 1,
            QUOTE => {
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2 + 1));
                line.push(QUOTE);
                backslashes = 0;
            }
            _ => {
                line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
                line.push(unit);
                backslashes = 0;
            }
        }
    }
    line.extend(std::iter::repeat_n(BACKSLASH, backslashes * 2));
    line.push(QUOTE);
}

/// This process's environment with `extra` set over it, as a Unicode environment block:
/// `name=value` strings, sorted by name without regard to case as the system expects, each
/// NUL-terminated, then one more NUL.
///
/// A name matches the same name in another case, as the system treats them. The `=C:`
/// entries `std` reads back from the system carry over, so the child keeps the current
/// directory of each drive.
fn environment_block(extra: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let sort_key = |name: &OsStr| -> Vec<u16> {
        name.to_string_lossy().to_uppercase().encode_utf16().collect()
    };
    for (name, _) in extra {
        // A name with `=` would read back as another name and value. Only the system's
        // own entries start with one, which this does not take from the caller.
        if name.is_empty() || name.encode_wide().any(|unit| unit == u16::from(b'=')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "(environment variable name): expected a name without '=' | received: {name:?}"
                ),
            ));
        }
    }
    let mut merged: BTreeMap<Vec<u16>, (OsString, OsString)> = BTreeMap::new();
    for (name, value) in std::env::vars_os().chain(extra.iter().cloned()) {
        merged.insert(sort_key(&name), (name, value));
    }
    let mut block = Vec::new();
    for (name, value) in merged.into_values() {
        block.extend(checked_units(&name, "environment variable name")?);
        block.push(u16::from(b'='));
        block.extend(checked_units(&value, "environment variable value")?);
        block.push(0);
    }
    // The block ends with an empty string: one NUL after the last entry's own. An empty
    // block needs two.
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::UI::Shell::CommandLineToArgvW;

    use super::*;
    use crate::win32::{LocalAllocation, from_wide_nul};

    /// What `CommandLineToArgvW` makes of `line`.
    fn split(line: &[u16]) -> Vec<String> {
        let mut count = 0;
        // SAFETY: `line` is NUL-terminated and `count` is writable.
        let argv = unsafe { CommandLineToArgvW(line.as_ptr(), &raw mut count) };
        assert!(!argv.is_null(), "(CommandLineToArgvW): {}", io::Error::last_os_error());
        let _free = LocalAllocation(argv.cast());
        // SAFETY: the system returned `count` pointers to NUL-terminated strings.
        let pointers = unsafe { std::slice::from_raw_parts(argv, usize::try_from(count).unwrap()) };
        // SAFETY: each pointer is one of those strings.
        pointers.iter().map(|&text| unsafe { from_wide_nul(text) }).collect()
    }

    #[test]
    fn command_line_splits_back_into_the_same_arguments() {
        let tricky = [
            "plain",
            "",
            "two words",
            "tab\there",
            "quote\"inside",
            "\"quoted\"",
            "trailing backslash\\",
            "trailing backslashes\\\\",
            "only\\",
            "\\\\",
            "back\\slash in the middle",
            "backslash before quote\\\"x",
            "backslashes before quote\\\\\"x",
            "\\\\server\\share\\ dir\\",
            "--flag=value with space",
            "ünïcode ✓",
            "a\"b c\"d",
            "\"",
            "\\\"",
        ];
        let program = std::path::Path::new(r"C:\Program Files\chaveiro\chaveiro-prompt.exe");
        let arguments: Vec<OsString> = tricky.iter().map(OsString::from).collect();
        let line = command_line(program, &arguments).unwrap();
        let parsed = split(&line);
        let expected: Vec<String> = std::iter::once(program.display().to_string())
            .chain(tricky.iter().map(ToString::to_string))
            .collect();
        assert_eq!(
            parsed,
            expected,
            "(command line {}): expected the arguments back",
            String::from_utf16_lossy(&line)
        );
    }

    #[test]
    fn command_line_refuses_a_nul() {
        let error = command_line(std::path::Path::new("program.exe"), &[OsString::from("a\0b")])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
        assert!(
            error.to_string().starts_with("(argument): expected text without NUL"),
            "received: {error}"
        );
    }

    #[test]
    fn environment_block_is_sorted_merged_and_double_terminated() {
        let extra = [
            (OsString::from("chaveiro_test_zeta"), OsString::from("1")),
            (OsString::from("CHAVEIRO_TEST_ALPHA"), OsString::from("with space=and equals")),
        ];
        let block = environment_block(&extra).unwrap();
        assert_eq!(&block[block.len() - 2..], [0, 0], "(block): expected a closing empty string");
        let entries: Vec<String> = block[..block.len() - 1]
            .split(|&unit| unit == 0)
            .map(String::from_utf16_lossy)
            .collect();
        let position = |prefix: &str| {
            entries
                .iter()
                .position(|entry| entry.starts_with(prefix))
                .unwrap_or_else(|| panic!("(block): expected {prefix} | received: {entries:?}"))
        };
        assert_eq!(
            entries[position("CHAVEIRO_TEST_ALPHA=")],
            "CHAVEIRO_TEST_ALPHA=with space=and equals"
        );
        assert_eq!(entries[position("chaveiro_test_zeta=")], "chaveiro_test_zeta=1");
        assert!(
            position("CHAVEIRO_TEST_ALPHA=") < position("chaveiro_test_zeta="),
            "(block): expected sorted by name"
        );
    }

    #[test]
    fn environment_extra_replaces_the_same_name_in_another_case() {
        // Some name this process has, in a different case.
        let (name, _) = std::env::vars_os()
            .find(|(name, _)| name.to_string_lossy().chars().all(|c| c.is_ascii_alphabetic()))
            .expect("(environment): expected a variable with a letters-only name");
        let lowered = OsString::from(name.to_string_lossy().to_lowercase());
        let block = environment_block(&[(lowered.clone(), OsString::from("replaced"))]).unwrap();
        let text = String::from_utf16_lossy(&block);
        let count = text
            .split('\0')
            .filter(|e| {
                e.to_uppercase().starts_with(&format!("{}=", name.to_string_lossy().to_uppercase()))
            })
            .count();
        assert_eq!(count, 1, "(block): expected the name once | received: {text:?}");
        assert!(text.contains(&format!("{}=replaced", lowered.to_string_lossy())));
    }

    #[test]
    fn environment_refuses_a_name_with_an_equals_sign() {
        let error = environment_block(&[(OsString::from("A=B"), OsString::from("v"))]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "received: {error}");
    }
}
