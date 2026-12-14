// SPDX-License-Identifier: GPL-3.0-or-later

//! The policies as children of this test binary see them, and a global window hook DLL
//! against a process born with them.
//!
//! The hook DLL is built here with `rustc` from [`HOOK_PROBE_SOURCE`]: when loaded into a
//! process that has [`MARKER_DIRECTORY_VARIABLE`] set, it writes a file named after the
//! process id there. The hook test sets its hook from a thread on a desktop of its own
//! ([`PrivateDesktop`]), with its two pump processes moved there, so the DLL loads into
//! nothing else the user runs.

use std::io::{BufRead, BufReader, Write};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, FreeLibrary, GENERIC_ALL, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CreateDesktopW, HDESK, OpenDesktopW, SetThreadDesktop,
};
use windows_sys::Win32::System::Threading::{GetCurrentThreadId, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, GetMessageW, MSG, PM_NOREMOVE, PM_REMOVE, PeekMessageW, PostThreadMessageW,
    SetWindowsHookExW, UnhookWindowsHookEx, WH_GETMESSAGE, WM_NULL, WM_QUIT,
};

use super::*;
use crate::mitigation::{Policies, apply_missing, read_back};
use crate::process::windows::create_process;
use crate::process::{ChildRequest, ChildStdio};
use crate::win32::wide;

/// Which part a re-executed test binary plays.
const ROLE_VARIABLE: &str = "CHAVEIRO_TEST_MITIGATION_ROLE";
/// Where the probe DLL says it was loaded.
const MARKER_DIRECTORY_VARIABLE: &str = "CHAVEIRO_TEST_HOOK_MARKER_DIR";
/// The directory holding the probe DLL, for the library search role.
const PROBE_DIRECTORY_VARIABLE: &str = "CHAVEIRO_TEST_PROBE_DIR";
/// The private desktop the pump role moves its message thread to.
const DESKTOP_VARIABLE: &str = "CHAVEIRO_TEST_HOOK_DESKTOP";
const READY_PREFIX: &str = "chaveiro-pump-thread=";

const HOOK_PROBE_SOURCE: &str = r#"
use std::ffi::c_void;

#[link(name = "user32")]
unsafe extern "system" {
    fn CallNextHookEx(hook: *mut c_void, code: i32, wparam: usize, lparam: isize) -> isize;
}

#[unsafe(no_mangle)]
pub extern "system" fn probe_hook(code: i32, wparam: usize, lparam: isize) -> isize {
    unsafe { CallNextHookEx(std::ptr::null_mut(), code, wparam, lparam) }
}

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(_module: *mut c_void, reason: u32, _reserved: *mut c_void) -> i32 {
    // DLL_PROCESS_ATTACH
    if reason == 1 {
        if let Some(directory) = std::env::var_os("CHAVEIRO_TEST_HOOK_MARKER_DIR") {
            let marker = std::path::Path::new(&directory).join(std::process::id().to_string());
            let _ = std::fs::write(marker, b"loaded");
        }
    }
    1
}
"#;

/// A directory under the system's temporary directory, removed on drop.
struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "chaveiro-mitigation-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        // A probe DLL stays locked until the last process that loaded it has ended.
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::fs::remove_dir_all(&self.0).is_err() && self.0.exists() {
            if Instant::now() > deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Removes the scratch directories of earlier runs that could not be removed then (a probe
/// DLL a process still held), once they are an hour old.
fn remove_stale_scratch_directories() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else { return };
    for entry in entries.flatten() {
        let stale = entry.file_name().to_string_lossy().starts_with("chaveiro-mitigation-")
            && entry
                .metadata()
                .and_then(|metadata| metadata.modified())
                .is_ok_and(|modified| modified.elapsed().unwrap_or_default().as_secs() > 3600);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// A desktop of its own for the hook test: a global hook reaches only the threads on the
/// desktop of the thread that sets it, so the probe DLL loads into the test's processes
/// and into nothing else the user runs, elevated or not.
struct PrivateDesktop {
    handle: HDESK,
    name: String,
}

impl PrivateDesktop {
    fn new() -> Self {
        let name = format!("chaveiro-test-hooks-{}", std::process::id());
        let wide_name = wide(&name);
        // SAFETY: the name is NUL-terminated; no device, mode or attributes.
        let handle = unsafe {
            CreateDesktopW(
                wide_name.as_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                GENERIC_ALL,
                ptr::null(),
            )
        };
        assert!(
            !handle.is_null(),
            "(CreateDesktopW {name}): expected a desktop | received: {}",
            io::Error::last_os_error()
        );
        Self { handle, name }
    }
}

impl Drop for PrivateDesktop {
    fn drop(&mut self) {
        // SAFETY: the handle came from CreateDesktopW and is closed once.
        unsafe { CloseDesktop(self.handle) };
    }
}

/// Moves the calling thread, which must have no window or hook yet, to desktop `name`.
fn move_this_thread_to_desktop(name: &str) {
    let wide_name = wide(name);
    // SAFETY: the name is NUL-terminated.
    let desktop = unsafe { OpenDesktopW(wide_name.as_ptr(), 0, 0, GENERIC_ALL) };
    assert!(!desktop.is_null(), "(OpenDesktopW {name}): {}", io::Error::last_os_error());
    // SAFETY: `desktop` is open; the thread has no window or hook. The desktop stays open
    // for as long as the thread is assigned to it.
    let moved = unsafe { SetThreadDesktop(desktop) };
    assert_ne!(moved, 0, "(SetThreadDesktop {name}): {}", io::Error::last_os_error());
}

/// The probe DLL, built into `directory`.
fn hook_probe(directory: &Path) -> PathBuf {
    let source = directory.join("chaveiro_hook_probe.rs");
    std::fs::write(&source, HOOK_PROBE_SOURCE).unwrap();
    let library = directory.join("chaveiro_hook_probe.dll");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc)
        .args(["--edition", "2024", "--crate-type", "cdylib", "-o"])
        .arg(&library)
        .arg(&source)
        .current_dir(directory)
        .output()
        .unwrap_or_else(|error| panic!("({rustc:?}): expected to run | received: {error}"));
    assert!(
        output.status.success(),
        "(rustc of the hook probe): expected success | received: {}; {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    library
}

/// A request for this test binary running test `name` of this module in `role`.
fn role_request(name: &str, role: &str) -> ChildRequest {
    let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    ChildRequest::new(std::env::current_exe().unwrap())
        .args([
            format!("{module}::{name}"),
            "--exact".into(),
            "--nocapture".into(),
            "--test-threads=1".into(),
        ])
        .envs([(ROLE_VARIABLE, role)])
        .stderr(ChildStdio::inherit())
}

/// Starts `request` born with `policies` and waits for it; true when it passed.
fn run_with(request: &ChildRequest, policies: Policies) -> bool {
    let created = create_process(request, None, 0, policies).unwrap();
    // SAFETY: the handle is open with full access.
    unsafe { WaitForSingleObject(created.process.as_raw_handle(), INFINITE) };
    let mut child = crate::process::ChildProcess::from(created);
    child.wait().unwrap().success()
}

#[test]
fn a_process_born_with_the_policies_reads_each_back_as_applied_and_one_without_as_failed() {
    const NAME: &str =
        "a_process_born_with_the_policies_reads_each_back_as_applied_and_one_without_as_failed";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("protected") => {
            for (name, outcome) in read_back(Policies::ALL) {
                assert!(outcome.is_applied(), "({name}): expected applied | received: {outcome}");
            }
            return;
        }
        Ok("plain") => {
            for (name, outcome) in read_back(Policies::ALL) {
                let text = outcome.to_string();
                assert!(
                    !outcome.is_applied() && text.contains("the policy is off"),
                    "({name} without the policy): expected failed as off | received: {text}"
                );
            }
            return;
        }
        _ => {}
    }
    assert!(run_with(&role_request(NAME, "protected"), Policies::ALL), "(protected child)");
    assert!(run_with(&role_request(NAME, "plain"), Policies::NONE), "(plain child)");
}

#[test]
fn after_the_restriction_a_library_beside_the_program_is_not_loaded_by_name() {
    const NAME: &str = "after_the_restriction_a_library_beside_the_program_is_not_loaded_by_name";
    if std::env::var(ROLE_VARIABLE).as_deref() == Ok("library-search") {
        let directory = PathBuf::from(std::env::var_os(PROBE_DIRECTORY_VARIABLE).unwrap());
        std::env::set_current_dir(&directory).unwrap();
        // The working directory is searched by default: the first copy loads by name.
        let before = wide("probe-before.dll");
        // SAFETY: the name is NUL-terminated; the library does nothing in this process.
        let module = unsafe { LoadLibraryW(before.as_ptr()) };
        assert!(
            !module.is_null(),
            "(probe-before.dll): expected loaded from the working directory"
        );
        assert!(restrict_library_search().is_applied(), "(restrict_library_search)");
        let after = wide("probe-after.dll");
        // SAFETY: as above.
        let module = unsafe { LoadLibraryW(after.as_ptr()) };
        let error = io::Error::last_os_error();
        assert!(
            module.is_null() && error.raw_os_error() == Some(ERROR_MOD_NOT_FOUND as i32),
            "(probe-after.dll after the restriction): expected ERROR_MOD_NOT_FOUND | received: \
             {module:?}, {error}"
        );
        return;
    }
    let scratch = ScratchDirectory::new("library-search");
    let probe = hook_probe(&scratch.0);
    for name in ["probe-before.dll", "probe-after.dll"] {
        std::fs::copy(&probe, scratch.0.join(name)).unwrap();
    }
    let request = role_request(NAME, "library-search")
        .envs([(PROBE_DIRECTORY_VARIABLE, scratch.0.as_os_str())]);
    assert!(run_with(&request, Policies::NONE), "(library search child)");
}

/// Plays a program with a message loop on the test's private desktop: a fresh thread moves
/// there, says its id, then pumps until `WM_QUIT`.
fn pump_messages() {
    let desktop = std::env::var(DESKTOP_VARIABLE).unwrap();
    std::thread::spawn(move || {
        move_this_thread_to_desktop(&desktop);
        pump_this_thread();
    })
    .join()
    .unwrap();
}

fn pump_this_thread() {
    let mut message = MSG::default();
    // SAFETY: `message` is writable; this creates the thread's message queue.
    unsafe { PeekMessageW(&raw mut message, ptr::null_mut(), 0, 0, PM_NOREMOVE) };
    let mut stdout = io::stdout();
    // SAFETY: no preconditions.
    let thread = unsafe { GetCurrentThreadId() };
    stdout.write_all(format!("\n{READY_PREFIX}{thread}\n").as_bytes()).unwrap();
    stdout.flush().unwrap();
    // SAFETY: `message` is writable; a null window takes every message of the thread.
    while unsafe { GetMessageW(&raw mut message, ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: `message` came from GetMessageW.
        unsafe { DispatchMessageW(&raw const message) };
    }
}

/// A child pumping messages, and the thread to post to.
struct Pump {
    child: crate::process::ChildProcess,
    thread: u32,
    _stdout: BufReader<io::PipeReader>,
}

fn start_pump(name: &str, markers: &Path, desktop: &str, policies: Policies) -> Pump {
    let (reader, writer) = io::pipe().unwrap();
    let request = role_request(name, "pump")
        .envs([(MARKER_DIRECTORY_VARIABLE, markers.as_os_str())])
        .envs([(DESKTOP_VARIABLE, desktop)])
        .stdout(writer);
    let created = create_process(&request, None, 0, policies).unwrap();
    drop(request);
    let child = crate::process::ChildProcess::from(created);
    let mut stdout = BufReader::new(reader);
    let mut seen = String::new();
    let thread = loop {
        let mut line = String::new();
        assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "(pump output): received {seen}");
        if let Some(thread) = line.trim().strip_prefix(READY_PREFIX) {
            break thread.parse().unwrap();
        }
        seen.push_str(&line);
    };
    Pump { child, thread, _stdout: stdout }
}

/// Keeps this thread's queue served for `duration`: a 32-bit program's hook calls come
/// back to the thread that set the hook.
fn serve_messages_for(duration: Duration) {
    let deadline = Instant::now() + duration;
    let mut message = MSG::default();
    while Instant::now() < deadline {
        // SAFETY: `message` is writable.
        while unsafe { PeekMessageW(&raw mut message, ptr::null_mut(), 0, 0, PM_REMOVE) } != 0 {
            // SAFETY: `message` came from PeekMessageW.
            unsafe { DispatchMessageW(&raw const message) };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The issue's case: a global `SetWindowsHookEx` hook from another program of the user is
/// not loaded into a process born with the policies, while it is loaded into one without
/// them, which shows the hook works.
#[test]
fn a_global_window_hook_dll_is_loaded_into_a_plain_process_but_not_a_protected_one() {
    const NAME: &str =
        "a_global_window_hook_dll_is_loaded_into_a_plain_process_but_not_a_protected_one";
    if std::env::var(ROLE_VARIABLE).as_deref() == Ok("pump") {
        return pump_messages();
    }
    remove_stale_scratch_directories();
    let desktop = PrivateDesktop::new();
    let markers = ScratchDirectory::new("hook-markers");
    let probe_directory = ScratchDirectory::new("hook-probe");
    let library = hook_probe(&probe_directory.0);
    let mut plain = start_pump(NAME, &markers.0, &desktop.name, Policies::NONE);
    let mut protected = start_pump(NAME, &markers.0, &desktop.name, Policies::ALL);
    let markers_of = |pump: &Pump| markers.0.join(pump.child.id().to_string());
    let (plain_marker, protected_marker) = (markers_of(&plain), markers_of(&protected));
    let (plain_thread, protected_thread) = (plain.thread, protected.thread);

    // The hook is set from a thread on the private desktop, so it reaches only the pumps.
    let desktop_name = desktop.name.clone();
    let (loaded_into_plain, loaded_into_protected) = std::thread::spawn(move || {
        move_this_thread_to_desktop(&desktop_name);
        hook_and_watch(
            &library,
            (plain_thread, &plain_marker),
            (protected_thread, &protected_marker),
        )
    })
    .join()
    .unwrap();

    for pump in [&mut plain, &mut protected] {
        // SAFETY: plain values.
        unsafe { PostThreadMessageW(pump.thread, WM_QUIT, 0, 0) };
        let _ = pump.child.wait();
    }
    drop(desktop);

    assert!(
        loaded_into_plain,
        "(hook DLL in the process without policies): expected loaded, or the check proves \
         nothing | received: no marker after 10 s"
    );
    assert!(
        !loaded_into_protected,
        "(hook DLL in the process with extension_points_disabled): expected not loaded | \
         received: its marker"
    );
}

/// Sets a global `WH_GETMESSAGE` hook from `library` on this thread's desktop, posts to
/// both pump threads until the plain one's marker shows up or 10 s pass, then unhooks.
/// Returns whether each marker exists.
fn hook_and_watch(
    library: &Path,
    (plain_thread, plain_marker): (u32, &Path),
    (protected_thread, protected_marker): (u32, &Path),
) -> (bool, bool) {
    let library = wide(&library.display().to_string());
    // SAFETY: the path is NUL-terminated; the probe does nothing in this process, which
    // does not have the marker variable.
    let module: HMODULE = unsafe { LoadLibraryW(library.as_ptr()) };
    assert!(!module.is_null(), "(probe DLL): {}", io::Error::last_os_error());
    // SAFETY: `module` is loaded; the name is NUL-terminated.
    let hook_procedure = unsafe { GetProcAddress(module, c"probe_hook".as_ptr().cast()) }
        .expect("(probe_hook): expected exported");
    // SAFETY: the export has the HOOKPROC signature; both are `extern "system"` pointers.
    let hook_procedure = unsafe {
        std::mem::transmute::<
            unsafe extern "system" fn() -> isize,
            unsafe extern "system" fn(i32, usize, isize) -> isize,
        >(hook_procedure)
    };
    // SAFETY: the procedure lives in `module`, which stays loaded until after the unhook;
    // thread 0 hooks every program on this thread's desktop, the private one.
    let hook = unsafe { SetWindowsHookExW(WH_GETMESSAGE, Some(hook_procedure), module, 0) };
    assert!(!hook.is_null(), "(SetWindowsHookExW): {}", io::Error::last_os_error());

    let deadline = Instant::now() + Duration::from_secs(10);
    while !plain_marker.exists() && Instant::now() < deadline {
        for thread in [plain_thread, protected_thread] {
            // SAFETY: plain values; a message to a thread that has a queue.
            unsafe { PostThreadMessageW(thread, WM_NULL, 0, 0) };
        }
        serve_messages_for(Duration::from_millis(100));
    }
    // A last round for the protected one, after the plain one loaded it.
    // SAFETY: as above.
    unsafe { PostThreadMessageW(protected_thread, WM_NULL, 0, 0) };
    serve_messages_for(Duration::from_millis(500));
    let loaded = (plain_marker.exists(), protected_marker.exists());

    // SAFETY: `hook` is the hook set above, unhooked once.
    unsafe { UnhookWindowsHookEx(hook) };
    // SAFETY: loaded above; its hook is gone.
    unsafe { FreeLibrary(module) };
    loaded
}

/// The fallback of an agent that serves without the restart: a process born without the
/// policies turns each on at run time and reads it back as applied; one born with them
/// has nothing left to set.
#[test]
fn a_process_born_without_the_policies_sets_each_at_run_time_and_one_with_them_sets_none() {
    const NAME: &str =
        "a_process_born_without_the_policies_sets_each_at_run_time_and_one_with_them_sets_none";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("late") => {
            let set = apply_missing(Policies::ALL);
            let names: Vec<_> = set.iter().map(|(name, _)| *name).collect();
            assert_eq!(names, Policies::ALL.names().collect::<Vec<_>>(), "(policies set late)");
            for (name, outcome) in set {
                assert!(
                    outcome.is_applied(),
                    "({name} set late): expected applied | received: {outcome}"
                );
            }
            for (name, outcome) in read_back(Policies::ALL) {
                assert!(outcome.is_applied(), "({name} read back): received {outcome}");
            }
            return;
        }
        Ok("born") => {
            let set = apply_missing(Policies::ALL);
            assert!(
                set.is_empty(),
                "(born with every policy): expected none to set | received: {set:?}"
            );
            return;
        }
        _ => {}
    }
    assert!(run_with(&role_request(NAME, "late"), Policies::NONE), "(child born without)");
    assert!(run_with(&role_request(NAME, "born"), Policies::ALL), "(child born with)");
}
