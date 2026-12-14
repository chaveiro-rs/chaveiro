// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows process mitigation policies, and where a program looks for the libraries it
//! loads after its start.
//!
//! The policies are set when a process is created (`PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`):
//! the agent's restarted process ([`crate::restart`]), and the window and the dialog, which
//! start through [`crate::process::spawn_restricted`], get [`Policies::ALL`]. Setting them
//! later with `SetProcessMitigationPolicy` would be too late for an AppInit DLL, which
//! `user32` loads before `main`.
//!
//! - `extension_points_disabled`: no AppInit DLLs, Winsock LSPs, global window hooks
//!   (`SetWindowsHookEx`) or legacy IMEs are loaded into the process.
//! - `remote_images_blocked`, `low_label_images_blocked`: no image from a network share or
//!   with a low integrity label.
//! - `system32_images_preferred`: a library found both in System32 and beside the program
//!   is loaded from System32.
//! - `strict_handle_checks`: using a handle that is not open ends the process instead of
//!   failing the call, so a handle closed and reused under the program is not acted on.
//! - `microsoft_signed_only` and `dynamic_code_prohibited`: only images Microsoft signed,
//!   and no code generated at run time. The window and the dialog hold them because Slint
//!   draws with its software renderer: no graphics driver is loaded. A text service that
//!   Microsoft did not sign, such as a third-party input method, does not load into them
//!   either.
//!
//! [`restrict_library_search`] is the one measure every program takes, first thing in
//! `main`: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`.
//!
//! Other systems have none of this: the readback says unsupported.

use crate::memory::MeasureOutcome;

#[cfg(windows)]
mod windows;

/// The name of [`restrict_library_search`] among the measures.
pub const LIBRARY_SEARCH_MEASURE: &str = "library_search_system32";

/// One policy: its name among the measures, its bit in the creation attribute, and where
/// `GetProcessMitigationPolicy` reports it.
#[derive(Debug, Clone, Copy)]
struct Policy {
    name: &'static str,
    /// The `PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON` bit (winbase.h).
    creation: u64,
    /// The `PROCESS_MITIGATION_POLICY` value to read it back with.
    #[cfg_attr(not(windows), expect(dead_code, reason = "only Windows reads policies back"))]
    query: i32,
    /// The bit of the policy structure's `Flags` that says it is on.
    #[cfg_attr(not(windows), expect(dead_code, reason = "only Windows reads policies back"))]
    flag: u32,
}

/// `ProcessDynamicCodePolicy`, `ProcessStrictHandleCheckPolicy`,
/// `ProcessExtensionPointDisablePolicy`, `ProcessSignaturePolicy`, `ProcessImageLoadPolicy`.
const DYNAMIC_CODE: i32 = 2;
const STRICT_HANDLE_CHECK: i32 = 3;
const EXTENSION_POINT_DISABLE: i32 = 6;
const SIGNATURE: i32 = 8;
const IMAGE_LOAD: i32 = 10;

/// Every policy chaveiro sets, in the order the measures list them.
const POLICIES: [Policy; 7] = [
    Policy {
        name: "extension_points_disabled",
        creation: 1 << 32,
        query: EXTENSION_POINT_DISABLE,
        flag: 1,
    },
    Policy { name: "remote_images_blocked", creation: 1 << 52, query: IMAGE_LOAD, flag: 1 },
    Policy { name: "low_label_images_blocked", creation: 1 << 56, query: IMAGE_LOAD, flag: 1 << 1 },
    Policy {
        name: "system32_images_preferred",
        creation: 1 << 60,
        query: IMAGE_LOAD,
        flag: 1 << 2,
    },
    Policy { name: "strict_handle_checks", creation: 1 << 24, query: STRICT_HANDLE_CHECK, flag: 1 },
    Policy { name: "microsoft_signed_only", creation: 1 << 44, query: SIGNATURE, flag: 1 },
    Policy { name: "dynamic_code_prohibited", creation: 1 << 36, query: DYNAMIC_CODE, flag: 1 },
];

/// A set of the policies above, as the creation attribute's value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policies(u64);

impl Policies {
    /// None: a process created with it gets the system's defaults.
    pub const NONE: Self = Self(0);

    /// Every policy: what the agent, the window and the dialog are born with.
    pub const ALL: Self = Self(
        POLICIES[0].creation
            | POLICIES[1].creation
            | POLICIES[2].creation
            | POLICIES[3].creation
            | POLICIES[4].creation
            | POLICIES[5].creation
            | POLICIES[6].creation,
    );

    /// The value of `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY`: 0 for none.
    #[must_use]
    pub const fn creation_value(self) -> u64 {
        self.0
    }

    /// The names of the policies in the set, in the order the measures list them.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.members().map(|policy| policy.name)
    }

    fn members(self) -> impl Iterator<Item = Policy> {
        POLICIES.into_iter().filter(move |policy| self.0 & policy.creation != 0)
    }
}

/// Reads back from the system whether each policy in `expected` is on in this process:
/// applied when it is, failed when it is off or cannot be read, unsupported on other
/// systems.
#[must_use]
pub fn read_back(expected: Policies) -> Vec<(&'static str, MeasureOutcome)> {
    expected.members().map(|policy| (policy.name, read_back_one(policy))).collect()
}

#[cfg(windows)]
fn read_back_one(policy: Policy) -> MeasureOutcome {
    match windows::policy_flags(policy.query) {
        Ok(flags) if flags & policy.flag != 0 => MeasureOutcome::Applied,
        Ok(flags) => MeasureOutcome::Failed(std::io::Error::other(format!(
            "the policy is off (flags {flags:#x})"
        ))),
        Err(error) => MeasureOutcome::Failed(error),
    }
}

#[cfg(not(windows))]
const fn read_back_one(_policy: Policy) -> MeasureOutcome {
    MeasureOutcome::Unsupported
}

/// Turns on, with `SetProcessMitigationPolicy`, each policy of `wanted` this process was
/// not born with, and says how each of those went: for an agent that serves from the
/// process its launcher started because the restart failed or was skipped. A policy set
/// this late does not stop what loaded before (an AppInit DLL loads with `user32`), but
/// holds from then on. Policies already on are left out; other systems have none, so the
/// list is empty there.
#[must_use]
pub fn apply_missing(wanted: Policies) -> Vec<(&'static str, MeasureOutcome)> {
    wanted
        .members()
        .filter(|policy| !read_back_one(*policy).is_applied())
        .filter_map(|policy| Some((policy.name, apply_one(policy)?)))
        .collect()
}

#[cfg(windows)]
#[expect(clippy::unnecessary_wraps, reason = "elsewhere there is nothing to apply")]
fn apply_one(policy: Policy) -> Option<MeasureOutcome> {
    Some(match windows::turn_on(policy.query, policy.flag) {
        Ok(()) => read_back_one(policy),
        Err(error) => MeasureOutcome::Failed(error),
    })
}

#[cfg(not(windows))]
const fn apply_one(_policy: Policy) -> Option<MeasureOutcome> {
    None
}

/// Limits the libraries this process loads after its start to System32, so none comes
/// from the working directory, the program's directory or `PATH`. Call it first thing in
/// `main`. Libraries the program imports are found before `main` and are not affected.
#[must_use]
pub fn restrict_library_search() -> MeasureOutcome {
    #[cfg(windows)]
    {
        windows::restrict_library_search()
    }
    #[cfg(not(windows))]
    {
        MeasureOutcome::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_policy_has_its_own_bit_and_name() {
        for (index, policy) in POLICIES.iter().enumerate() {
            assert_eq!(policy.creation.count_ones(), 1, "({}): expected one bit", policy.name);
            for other in &POLICIES[index + 1..] {
                assert_ne!(policy.creation, other.creation, "({} and {})", policy.name, other.name);
                assert_ne!(policy.name, other.name);
            }
        }
    }

    #[test]
    fn the_set_of_all_names_every_policy_in_order_and_none_names_nothing() {
        let all: Vec<_> = Policies::ALL.names().collect();
        assert_eq!(
            all,
            [
                "extension_points_disabled",
                "remote_images_blocked",
                "low_label_images_blocked",
                "system32_images_preferred",
                "strict_handle_checks",
                "microsoft_signed_only",
                "dynamic_code_prohibited",
            ]
        );
        assert_eq!(Policies::NONE.creation_value(), 0);
        assert_eq!(Policies::NONE.names().count(), 0);
        assert!(read_back(Policies::NONE).is_empty());
    }

    #[cfg(not(windows))]
    #[test]
    fn other_systems_have_no_policies_and_no_library_search() {
        for (name, outcome) in read_back(Policies::ALL) {
            assert!(
                matches!(outcome, MeasureOutcome::Unsupported),
                "({name}): expected unsupported | received: {outcome}"
            );
        }
        assert!(matches!(restrict_library_search(), MeasureOutcome::Unsupported));
    }
}
