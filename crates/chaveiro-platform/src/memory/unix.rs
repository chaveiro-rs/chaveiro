// SPDX-License-Identifier: GPL-3.0-or-later

//! Unix: `mlock` for pages, `prctl` (Linux) or `ptrace` (macOS) and `setrlimit` for the
//! process.

#![allow(unsafe_code)]

use std::io;
use std::ptr;

use super::{Hardening, HardeningScope, MeasureOutcome};
use crate::process::{ChildProcess, ChildRequest};

/// Used if `sysconf` cannot tell, which no supported system does.
const FALLBACK_PAGE_SIZE: usize = 4096;

fn os_error(call: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("({call}): expected success | received: {error}"))
}

fn outcome(succeeded: bool, call: &str) -> MeasureOutcome {
    if succeeded { MeasureOutcome::Applied } else { MeasureOutcome::Failed(os_error(call)) }
}

pub(super) fn page_size() -> usize {
    // SAFETY: `sysconf` only reads a system constant.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(size).ok().filter(|size| *size > 0).unwrap_or(FALLBACK_PAGE_SIZE)
}

// `mlock`, `munlock` and `madvise` act on the mapping, never on the bytes: an address that
// is not mapped fails with ENOMEM instead of faulting. That is why these take a plain
// address and are safe to call with any value.

pub(super) fn pin_pages(start: usize, length: usize) -> io::Result<()> {
    let address = ptr::with_exposed_provenance_mut::<libc::c_void>(start);
    // SAFETY: see above; `mlock` reads and writes no memory.
    if unsafe { libc::mlock(address, length) } != 0 {
        return Err(os_error("mlock"));
    }
    // `harden_process` turns core dumps off already. This keeps the pages out of a dump
    // that is taken anyway. A failure leaves the pin, which is what matters, in place.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: see above; MADV_DONTDUMP only flags the pages for the core dump writer.
        unsafe { libc::madvise(address, length, libc::MADV_DONTDUMP) };
    }
    Ok(())
}

pub(super) fn unpin_pages(start: usize, length: usize) -> io::Result<()> {
    let address = ptr::with_exposed_provenance_mut::<libc::c_void>(start);
    // The allocator will reuse the page for ordinary data.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: see above; MADV_DODUMP only clears the flag `pin_pages` set.
        unsafe { libc::madvise(address, length, libc::MADV_DODUMP) };
    }
    // SAFETY: see above; `munlock` reads and writes no memory.
    if unsafe { libc::munlock(address, length) } != 0 {
        return Err(os_error("munlock"));
    }
    Ok(())
}

/// The daemon and its helpers get the same measures: nothing here changes what new objects
/// are born with. A launcher gets only the one `execve` undoes, as the rest is inherited.
pub(super) fn harden_process(scope: HardeningScope) -> Hardening {
    let inherited = scope != HardeningScope::Launcher;
    Hardening {
        not_dumpable: clear_dumpable(),
        core_size_zeroed: if inherited { zero_core_size() } else { MeasureOutcome::Unsupported },
        no_new_privileges: if inherited {
            forbid_new_privileges()
        } else {
            MeasureOutcome::Unsupported
        },
        ..Hardening::unsupported()
    }
}

/// No program this process starts gains privileges through `execve`, set-user-ID or file
/// capabilities. The daemon and its helpers start none that needs them; a program that
/// gets into one of them gains nothing from starting one either.
#[cfg(target_os = "linux")]
fn forbid_new_privileges() -> MeasureOutcome {
    let set: libc::c_ulong = 1;
    let unused: libc::c_ulong = 0;
    // SAFETY: PR_SET_NO_NEW_PRIVS takes integers only (the kernel requires the three unused
    // ones to be zero) and touches no memory of the caller.
    let result = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, set, unused, unused, unused) };
    outcome(result == 0, "prctl(PR_SET_NO_NEW_PRIVS, 1)")
}

#[cfg(not(target_os = "linux"))]
fn forbid_new_privileges() -> MeasureOutcome {
    MeasureOutcome::Unsupported
}

/// Nothing on this system restricts what new objects are born with, so there is no window
/// to open.
pub(super) fn with_open_window<T>(work: impl FnOnce() -> T) -> io::Result<T> {
    Ok(work())
}

/// A child is covered from its `exec`, with no step of ours: see
/// [`crate::process::spawn_restricted`].
pub(super) fn spawn_restricted(request: ChildRequest) -> io::Result<ChildProcess> {
    request.spawn()
}

/// See [`crate::process::spawn_restricted_after`]: with no window to open, it prepares
/// and spawns.
pub(super) fn spawn_restricted_after<P>(
    prepare: impl FnOnce() -> io::Result<(ChildRequest, P)>,
) -> io::Result<(ChildProcess, P)> {
    let (request, prepared) = prepare()?;
    Ok((request.spawn()?, prepared))
}

#[cfg(target_os = "linux")]
fn clear_dumpable() -> MeasureOutcome {
    // The kernel reads the argument as an unsigned long; pass one through the varargs.
    let not_dumpable: libc::c_ulong = 0;
    // SAFETY: PR_SET_DUMPABLE takes one integer and touches no memory of the caller.
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, not_dumpable) };
    outcome(result == 0, "prctl(PR_SET_DUMPABLE, 0)")
}

/// macOS has no dumpable flag; `PT_DENY_ATTACH` is its closest measure. It stops a debugger
/// from attaching through `ptrace`, and a debugger already attached makes the process exit.
/// It does not govern the Mach task port: `task_for_pid` is ruled by code signing (the
/// hardened runtime), so it stops neither a root process nor one with the debugger
/// entitlement.
#[cfg(target_os = "macos")]
fn clear_dumpable() -> MeasureOutcome {
    // SAFETY: PT_DENY_ATTACH ignores the pid, address and data arguments, and touches no
    // memory of the caller.
    let result = unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, ptr::null_mut(), 0) };
    outcome(result == 0, "ptrace(PT_DENY_ATTACH)")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn clear_dumpable() -> MeasureOutcome {
    MeasureOutcome::Unsupported
}

fn zero_core_size() -> MeasureOutcome {
    // The hard limit too, so nothing in the process can raise it again.
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is a valid rlimit that outlives the call.
    let result = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) };
    outcome(result == 0, "setrlimit(RLIMIT_CORE, 0)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::tests::{
        assert_child_test_passed, hardened_child_command, is_hardened_child,
    };

    fn core_limit() -> (libc::rlim_t, libc::rlim_t) {
        let mut limit = libc::rlimit { rlim_cur: 1, rlim_max: 1 };
        // SAFETY: `limit` is a writable rlimit that outlives the call.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) }, 0);
        (limit.rlim_cur, limit.rlim_max)
    }

    #[test]
    fn hardened_child_is_not_dumpable_and_has_no_core_size() {
        if !is_hardened_child() {
            let output = hardened_child_command(
                module_path!(),
                "hardened_child_is_not_dumpable_and_has_no_core_size",
            )
            .output()
            .unwrap();
            assert_child_test_passed(&output);
            return;
        }

        let hardening = crate::memory::harden_process(HardeningScope::Daemon);
        assert!(
            hardening.core_size_zeroed.is_applied(),
            "(core_size_zeroed): expected applied | received: {}",
            hardening.core_size_zeroed
        );
        assert_eq!(core_limit(), (0, 0), "(RLIMIT_CORE): expected (0, 0)");
        #[cfg(target_os = "linux")]
        {
            assert!(
                hardening.not_dumpable.is_applied(),
                "(not_dumpable): expected applied | received: {}",
                hardening.not_dumpable
            );
            // SAFETY: PR_GET_DUMPABLE takes no argument and returns the flag.
            let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE) };
            assert_eq!(dumpable, 0, "(PR_GET_DUMPABLE): expected 0 | received: {dumpable}");
            assert!(
                hardening.no_new_privileges.is_applied(),
                "(no_new_privileges): expected applied | received: {}",
                hardening.no_new_privileges
            );
            let unused: libc::c_ulong = 0;
            // SAFETY: PR_GET_NO_NEW_PRIVS takes integers only, which the kernel requires to
            // be zero, and returns the flag.
            let no_new_privileges =
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, unused, unused, unused, unused) };
            assert_eq!(
                no_new_privileges, 1,
                "(PR_GET_NO_NEW_PRIVS): expected 1 | received: {no_new_privileges}"
            );
        }
        #[cfg(not(target_os = "linux"))]
        assert!(
            !hardening.no_new_privileges.is_applied(),
            "(no_new_privileges outside Linux): expected unsupported | received: {}",
            hardening.no_new_privileges
        );
        #[cfg(target_os = "macos")]
        assert!(
            hardening.not_dumpable.is_applied(),
            "(not_dumpable, ptrace PT_DENY_ATTACH): expected applied | received: {}",
            hardening.not_dumpable
        );
        assert!(!hardening.working_set_raised.is_applied());
    }

    #[test]
    fn a_hardened_launcher_leaves_its_program_the_core_limit_and_new_privileges() {
        if !is_hardened_child() {
            let output = hardened_child_command(
                module_path!(),
                "a_hardened_launcher_leaves_its_program_the_core_limit_and_new_privileges",
            )
            .output()
            .unwrap();
            assert_child_test_passed(&output);
            return;
        }

        let before = core_limit();
        let hardening = crate::memory::harden_process(HardeningScope::Launcher);
        assert!(!hardening.core_size_zeroed.is_applied());
        assert!(!hardening.no_new_privileges.is_applied());
        assert_eq!(core_limit(), before, "(RLIMIT_CORE): expected it untouched");
        assert!(hardening.not_dumpable.is_applied(), "received: {}", hardening.not_dumpable);
    }

    #[test]
    fn page_size_is_a_power_of_two() {
        let size = page_size();
        assert!(size.is_power_of_two(), "(page size): expected a power of two | received: {size}");
    }

    #[test]
    fn pinning_an_unmapped_address_fails_instead_of_faulting() {
        // A page that was mapped and released is unmapped on every system; page zero is
        // not, since macOS maps it with no access and `mlock` accepts that.
        let length = page_size();
        // SAFETY: an anonymous private mapping of one page; the result is checked below.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                length,
                libc::PROT_NONE,
                libc::MAP_ANON | libc::MAP_PRIVATE,
                -1,
                0,
            )
        };
        assert_ne!(mapped, libc::MAP_FAILED, "(mmap): expected a page | received: MAP_FAILED");
        // SAFETY: `mapped` and `length` are what `mmap` returned and were asked for.
        assert_eq!(unsafe { libc::munmap(mapped, length) }, 0, "(munmap): expected success");
        let error = pin_pages(mapped.expose_provenance(), length).unwrap_err();
        assert!(error.to_string().starts_with("(mlock)"), "received: {error}");
    }
}
