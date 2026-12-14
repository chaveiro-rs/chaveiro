// SPDX-License-Identifier: GPL-3.0-or-later

//! The restart as the agent makes it, played by this test binary: a launcher role starts a
//! restarted role through [`launch`], the way `chaveiro-agent` restarts itself, and the
//! test then looks at every handle in the system that names the restarted process.

use std::ffi::c_void;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::{
    CloseHandle, CompareObjectHandles, DUPLICATE_SAME_ACCESS, DuplicateHandle,
};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_DUP_HANDLE, PROCESS_TERMINATE,
};

use super::*;
use crate::win32::CurrentUser;

/// Which part of a restart a re-executed test binary plays.
const ROLE_VARIABLE: &str = "CHAVEIRO_TEST_RESTART_ROLE";
/// The name of the started signal's pipe, for the restarted role. The agent passes it
/// as an argument, which the test harness would refuse.
const SIGNAL_VARIABLE: &str = "CHAVEIRO_TEST_RESTART_SIGNAL";
/// The status the restarted role ends with in a test of a failure before serving.
const FAILED_BEFORE_SERVING: i32 = 7;
const PID_PREFIX: &str = "chaveiro-restarted-pid=";
const HELD_PREFIX: &str = "chaveiro-full-access-held-ns=";

/// What every program of the user may hold on the agent: the restricted list's grant.
const ALLOWED_ACCESS: u32 =
    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE | PROCESS_TERMINATE;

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
struct HandleEntry {
    object: *mut c_void,
    process_id: usize,
    value: usize,
    granted_access: u32,
    _creator_back_trace_index: u16,
    object_type_index: u16,
    _attributes: u32,
    _reserved: u32,
}

/// Every open handle of the system.
fn system_handles() -> Vec<HandleEntry> {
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

/// Opens process `id` for `access`.
fn open(id: u32, access: u32) -> Option<OwnedHandle> {
    // SAFETY: plain values; the result is checked before use.
    let handle = unsafe { OpenProcess(access, 0, id) };
    // SAFETY: the call succeeded, so `handle` is open and this code owns it.
    (!handle.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Whether process `id` runs as the user this test runs as. A process whose token this
/// test cannot read is not counted: no program of the user can read it either.
fn runs_as_this_user(id: u32, user: &CurrentUser) -> bool {
    let Some(process) = open(id, PROCESS_QUERY_LIMITED_INFORMATION) else { return false };
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `process` is open with the access the call needs; `token` is writable.
    if unsafe { OpenProcessToken(process.as_raw_handle(), TOKEN_QUERY, &raw mut token) } == 0 {
        return false;
    }
    // SAFETY: the call succeeded, so `token` is open and this code owns it.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut buffer = vec![0_u64; 64];
    let mut needed = 0_u32;
    // SAFETY: `buffer` is writable for its length and aligned for TOKEN_USER.
    let ok = unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            u32::try_from(buffer.len() * 8).unwrap(),
            &raw mut needed,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: on success the buffer starts with a TOKEN_USER the system wrote.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: both SIDs are valid: one inside `buffer`, the other `user`'s.
    unsafe { EqualSid(sid, user.sid()) != 0 }
}

/// Whether the handle `entry` describes names the same process as `target`, told by
/// copying it into this process: it works when the kernel hides object addresses from
/// this test, and it is what another program of the user would do.
fn names_the_same_process(entry: &HandleEntry, holder: &OwnedHandle, target: &OwnedHandle) -> bool {
    // SAFETY: the pseudo handle of the current process is always valid.
    let this = unsafe { GetCurrentProcess() };
    let mut copy: HANDLE = ptr::null_mut();
    // SAFETY: `holder` is open with PROCESS_DUP_HANDLE; the value is the holder's to name;
    // `copy` is writable.
    let ok = unsafe {
        DuplicateHandle(
            holder.as_raw_handle(),
            ptr::with_exposed_provenance_mut(entry.value),
            this,
            &raw mut copy,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 {
        return false;
    }
    // SAFETY: both handles are open.
    let same = unsafe { CompareObjectHandles(copy, target.as_raw_handle()) } != 0;
    // SAFETY: `copy` is open and this code owns it.
    unsafe { CloseHandle(copy) };
    same
}

/// The handles to process `target_id` that some program of the user could copy and that
/// grant more than [`ALLOWED_ACCESS`]: `(holder pid, handle value, access)`.
fn handles_beyond_the_restricted_grant(target_id: u32) -> Vec<(u32, usize, u32)> {
    let target = open(target_id, PROCESS_QUERY_LIMITED_INFORMATION).unwrap_or_else(|| {
        panic!(
            "(process {target_id}): expected it open to query | received: {}",
            io::Error::last_os_error()
        )
    });
    let user = CurrentUser::query().unwrap();
    let own = std::process::id();
    let entries = system_handles();
    // Our own handle to the target gives the type index of a process handle, and its object
    // address when the kernel shows them.
    let own_entry = entries
        .iter()
        .find(|entry| {
            entry.process_id == own as usize && entry.value == target.as_raw_handle().addr()
        })
        .copied()
        .expect("(system handles): expected this test's own handle to the target");
    let mut found = Vec::new();
    for entry in &entries {
        let holder_id = u32::try_from(entry.process_id).unwrap_or(0);
        if entry.object_type_index != own_entry.object_type_index
            || holder_id == own
            || entry.granted_access & !ALLOWED_ACCESS == 0
        {
            continue;
        }
        if !own_entry.object.is_null() && entry.object != own_entry.object {
            continue;
        }
        // A holder the user's programs cannot copy handles out of is out of reach.
        let Some(holder) = open(holder_id, PROCESS_DUP_HANDLE) else { continue };
        if runs_as_this_user(holder_id, &user) && names_the_same_process(entry, &holder, &target) {
            found.push((holder_id, entry.value, entry.granted_access));
        }
    }
    found
}

/// The test binary running test `name` of this module in `role`.
fn role_command(name: &str, role: &str) -> Command {
    let module = module_path!().split_once("::").map_or("", |(_, rest)| rest);
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([&format!("{module}::{name}"), "--exact", "--nocapture", "--test-threads=1"])
        .env(ROLE_VARIABLE, role);
    command
}

/// Plays the launcher: starts `restarted_role` the way the agent restarts itself, says how
/// long it held the full handle, and exits with the status the agent's would.
fn play_launcher(name: &str, restarted_role: &str) -> ! {
    let launched = launch(restarted_request(name, restarted_role), |request, signal| {
        request.envs([(SIGNAL_VARIABLE, signal)])
    })
    .unwrap();
    println!("\n{HELD_PREFIX}{}", launched.full_access_held.as_nanos());
    std::process::exit(launched.code);
}

/// The request that starts this test binary in `restarted_role`, as the agent's restart
/// starts the agent.
fn restarted_request(name: &str, restarted_role: &str) -> ChildRequest {
    ChildRequest::new(std::env::current_exe().unwrap())
        .args(role_command(name, restarted_role).get_args())
        .envs([(ROLE_VARIABLE, restarted_role)])
        .stdin(ChildStdio::inherit())
        .stdout(ChildStdio::inherit())
        .stderr(ChildStdio::inherit())
}

/// Plays the restarted agent: hears from its first process, says its pid, says it serves,
/// and waits for its standard input to close.
fn play_restarted() {
    let value = std::env::var(SIGNAL_VARIABLE).unwrap();
    let (pipe, outcome) = connect(&SignalName::parse(&value).unwrap()).unwrap();
    assert!(
        outcome.is_applied(),
        "(restart outcome heard over {value}): expected applied | received: {outcome}"
    );
    let started = StartedSignal { pipe: Some(pipe) };
    let mut stdout = io::stdout();
    stdout.write_all(format!("\n{PID_PREFIX}{}\n", std::process::id()).as_bytes()).unwrap();
    stdout.flush().unwrap();
    started.send();
    let _ = io::stdin().read(&mut [0_u8; 1]);
}

/// The value after `prefix` on a line of `text`.
fn value_after(text: &str, prefix: &str) -> Option<u128> {
    text.lines().find_map(|line| line.trim().strip_prefix(prefix)).and_then(|v| v.parse().ok())
}

#[test]
fn no_program_of_the_user_holds_more_than_the_restricted_grant_on_the_restarted_process() {
    const NAME: &str =
        "no_program_of_the_user_holds_more_than_the_restricted_grant_on_the_restarted_process";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("launcher") => play_launcher(NAME, "restarted"),
        Ok("restarted") => return play_restarted(),
        _ => {}
    }
    let mut launcher = role_command(NAME, "launcher")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(launcher.stdout.take().unwrap());
    let mut seen = String::new();
    while value_after(&seen, PID_PREFIX).is_none() || value_after(&seen, HELD_PREFIX).is_none() {
        let mut line = String::new();
        assert_ne!(
            stdout.read_line(&mut line).unwrap(),
            0,
            "(launcher output): expected the restarted pid and the time held | received: {seen}"
        );
        seen.push_str(&line);
    }
    let status = launcher.wait().unwrap();
    assert_eq!(
        status.code(),
        Some(0),
        "(launcher once the restarted process serves): expected 0 | received: {status}"
    );
    let restarted = u32::try_from(value_after(&seen, PID_PREFIX).unwrap()).unwrap();
    let held = value_after(&seen, HELD_PREFIX).unwrap();
    println!("the launcher held a full-access handle for {held} ns");
    let waitable = open(restarted, PROCESS_SYNCHRONIZE).unwrap();

    let found = handles_beyond_the_restricted_grant(restarted);

    // The restarted process ends once its standard input, shared through the launcher,
    // closes.
    drop(launcher.stdin.take());
    // SAFETY: the handle is open with SYNCHRONIZE.
    unsafe { WaitForSingleObject(waitable.as_raw_handle(), 10_000) };
    assert!(
        found.is_empty(),
        "(handles to the restarted process {restarted}): expected none beyond query, wait and \
         end in a program of the user | received (holder pid, handle, access): {found:x?}"
    );
}

/// The check above against a running agent, for a manual run against an agent a launcher
/// started (the `Run` key at login, `chaveiro autostart`, a shell):
/// `CHAVEIRO_TEST_AGENT_PID=<pid> cargo test -p chaveiro-platform -- --ignored --nocapture
/// a_running_agent`.
#[test]
#[ignore = "needs CHAVEIRO_TEST_AGENT_PID, the pid of an agent started for the check"]
fn a_running_agent_has_no_handle_beyond_the_restricted_grant_in_a_program_of_the_user() {
    let pid: u32 = std::env::var("CHAVEIRO_TEST_AGENT_PID")
        .expect("(CHAVEIRO_TEST_AGENT_PID): expected the pid of the agent to check")
        .parse()
        .expect("(CHAVEIRO_TEST_AGENT_PID): expected a number");
    let found = handles_beyond_the_restricted_grant(pid);
    for (holder, value, access) in &found {
        println!("holder {holder} handle {value:#x} access {access:#x}");
    }
    assert!(
        found.is_empty(),
        "(handles to agent {pid}): expected none beyond query, wait and end in a program of \
         the user | received (holder pid, handle, access): {found:x?}"
    );
}

/// The check above against a launcher that keeps the handle `std` returned: it must find
/// it, or its silence about the restart proves nothing.
#[test]
fn the_check_finds_a_launcher_that_keeps_its_full_access_handle() {
    const NAME: &str = "the_check_finds_a_launcher_that_keeps_its_full_access_handle";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("keeping-launcher") => {
            let mut started = role_command(NAME, "started")
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .spawn()
                .unwrap();
            println!("\n{PID_PREFIX}{}", started.id());
            let _ = io::stdin().read(&mut [0_u8; 1]);
            let _ = started.wait();
            return;
        }
        Ok("started") => {
            let _ = io::stdin().read(&mut [0_u8; 1]);
            return;
        }
        _ => {}
    }
    let mut launcher = role_command(NAME, "keeping-launcher")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = BufReader::new(launcher.stdout.take().unwrap());
    let mut seen = String::new();
    while value_after(&seen, PID_PREFIX).is_none() {
        let mut line = String::new();
        assert_ne!(stdout.read_line(&mut line).unwrap(), 0, "(launcher output): received {seen}");
        seen.push_str(&line);
    }
    let started = u32::try_from(value_after(&seen, PID_PREFIX).unwrap()).unwrap();

    let found = handles_beyond_the_restricted_grant(started);

    drop(launcher.stdin.take());
    let _ = launcher.wait();
    assert!(
        found.iter().any(|(holder, _, _)| *holder == launcher.id()),
        "(handles to process {started}, started with std by {}): expected the launcher's full \
         handle found | received: {found:x?}",
        launcher.id()
    );
}

#[test]
fn the_launcher_exits_with_the_status_of_an_agent_that_ends_before_serving() {
    const NAME: &str = "the_launcher_exits_with_the_status_of_an_agent_that_ends_before_serving";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("launcher") => play_launcher(NAME, "failing"),
        Ok("failing") => std::process::exit(FAILED_BEFORE_SERVING),
        _ => {}
    }
    let output = role_command(NAME, "launcher").stdin(Stdio::null()).output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(FAILED_BEFORE_SERVING),
        "(launcher of an agent that failed): expected its status | received: {}; stdout: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
}

/// A program of the user that reads the pipe's name and connects before the restarted
/// process is let go with nothing sent, and the restarted process still gets through.
#[test]
fn a_stranger_on_the_pipe_gets_nothing_and_the_restarted_process_gets_through() {
    const NAME: &str = "a_stranger_on_the_pipe_gets_nothing_and_the_restarted_process_gets_through";
    match std::env::var(ROLE_VARIABLE).as_deref() {
        Ok("stranger-launcher") => {
            let mut stranger = None;
            let launched = launch(restarted_request(NAME, "restarted"), |request, signal| {
                // The launcher's own process plays the stranger: its pid is not the child's.
                let name = SignalName::parse(signal).unwrap();
                stranger = Some(open_signal_pipe(&name, Duration::from_secs(5)).unwrap());
                request.envs([(SIGNAL_VARIABLE, signal)])
            })
            .unwrap();
            let mut stranger = stranger.unwrap();
            let mut heard = [0_u8; 4];
            let read = stranger.read(&mut heard);
            assert!(
                !matches!(read, Ok(count) if count > 0),
                "(stranger's read): expected nothing, the pipe let go | received: {read:?}"
            );
            std::process::exit(launched.code);
        }
        Ok("restarted") => return play_restarted(),
        _ => {}
    }
    let output = role_command(NAME, "stranger-launcher").stdin(Stdio::null()).output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        output.status.code(),
        Some(0),
        "(launcher with a stranger on the pipe): expected 0, the restarted process served | \
         received: {}; stdout: {stdout}; stderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        value_after(&stdout, PID_PREFIX).is_some(),
        "(launcher output): expected the restarted pid | received: {stdout}"
    );
}

#[test]
fn the_restriction_status_reaches_the_restarted_process_as_its_outcome() {
    let applied = restriction_outcome(restriction_status(&Ok(())));
    assert!(applied.is_applied(), "(restricted): expected applied | received: {applied}");

    let denied = io::Error::from_raw_os_error(5);
    let status = restriction_status(&Err(denied));
    assert_eq!(status, 5, "(access denied): expected its code");
    let MeasureOutcome::Failed(error) = restriction_outcome(status) else {
        panic!("(access denied): expected failed");
    };
    let expected = format!(
        "(first process of the restart): expected its own access list restricted | received: {}",
        io::Error::from_raw_os_error(5)
    );
    assert_eq!(error.to_string(), expected);

    let uncoded = restriction_status(&Err(io::Error::other("no code")));
    assert_eq!(uncoded, NO_ERROR_CODE);
    let MeasureOutcome::Failed(error) = restriction_outcome(uncoded) else {
        panic!("(error without a code): expected failed");
    };
    assert!(
        error.to_string().ends_with("received: an error without a code"),
        "(error without a code): received {error}"
    );
}

#[test]
fn a_pipe_owned_by_nobody_waiting_is_reported_not_found() {
    let name = SignalName::random().unwrap();
    let error = connect(&name).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound, "({name}): received {error}");
    assert!(
        error.to_string().starts_with(&format!(
            "(started signal {name}): expected the first process's pipe | received: "
        )),
        "({name}): received {error}"
    );
}
