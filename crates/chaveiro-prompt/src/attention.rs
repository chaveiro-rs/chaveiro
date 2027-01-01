// SPDX-License-Identifier: GPL-3.0-or-later

//! Whether the dialog may take the keyboard.
//!
//! A dialog that grabs the keyboard catches whatever the user was typing somewhere else,
//! and one that never does makes them reach for the mouse after every `git push`. The
//! dialog takes the keyboard only for a request the user is waiting for: one made by the
//! program in front of them, by something that program started, or by a program whose
//! console that window shows. A request out of the
//! background still opens on top, and waits there to be clicked.

use chaveiro_prompt_proto::{Origin, PromptRequest};

/// How far up the chain of parents the requester is followed. A terminal or an editor is a
/// handful of steps above the `ssh` it started; the limit only bounds a malformed chain.
pub const LINEAGE_LIMIT: usize = 32;

/// The id of the process whose window the user may be looking at, or `None` when the id is
/// not one of this machine's processes.
///
/// A request out of WSL carries a Linux process id: following it on Windows would read
/// whichever unrelated process has the same number. A forwarded request comes through the
/// local `ssh`, but the host at the other end decides when: the user may be typing into that
/// very session, a password included, so it never takes the keyboard either. A request out of
/// a container has an id of the host, but the program behind it has no window there to look
/// at, so it is not followed.
#[must_use]
pub fn requester_to_follow(request: &PromptRequest) -> Option<u32> {
    match request.origin {
        // Unknown is a local peer whose client did not say; the id still comes from the pipe.
        Origin::Local | Origin::Unknown => request.process.as_ref().map(|process| process.pid),
        Origin::Wsl { .. } | Origin::Container { .. } | Origin::Forwarded { .. } => None,
    }
}

/// True when the process in front is the requester or one of the processes that started
/// it, or the window in front shows the requester's console, so the user is looking at the
/// program this request comes from.
///
/// `front` is the process that owns the window with the keyboard, `requester` the process
/// that asked and `ancestors` its parent, grandparent and so on. `console_in_front` says
/// whether the requester's console is in the window in front: Windows Terminal, when it is
/// the default terminal, hosts the console of a program started from Explorer without
/// being among its parents.
///
/// The checks run cheapest first and stop at the first answer: `ancestors` is read only as
/// far as needed, and `console_in_front`, which attaches to the requester's console, is
/// called only when no window is in front of a process of the lineage. With no window in
/// front, nothing is read: no console can be in front either.
#[must_use]
pub fn user_is_waiting(
    front: Option<u32>,
    requester: u32,
    ancestors: impl IntoIterator<Item = u32>,
    console_in_front: impl FnOnce() -> bool,
) -> bool {
    let Some(front) = front else { return false };
    front == requester
        || ancestors.into_iter().any(|ancestor| ancestor == front)
        || console_in_front()
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use chaveiro_prompt_proto::{Action, Ask, KeySource, PROTOCOL_VERSION, Process, Subject};

    use super::*;

    const SSH: u32 = 500;
    /// git, the shell and the terminal that started `ssh`, nearest first.
    const LINEAGE: [u32; 3] = [400, 300, 200];

    /// A console probe that answers `in_front` and counts its calls.
    struct FakeConsoleProbe {
        in_front: bool,
        calls: Cell<u32>,
    }

    impl FakeConsoleProbe {
        fn answering(in_front: bool) -> Self {
            Self { in_front, calls: Cell::new(0) }
        }

        fn probe(&self) -> impl FnOnce() -> bool + '_ {
            || {
                self.calls.set(self.calls.get() + 1);
                self.in_front
            }
        }
    }

    fn no_console() -> bool {
        false
    }

    #[test]
    fn terminal_in_front_that_started_the_requester_means_the_user_is_waiting() {
        assert!(user_is_waiting(Some(200), SSH, LINEAGE, no_console));
        assert!(user_is_waiting(Some(400), SSH, LINEAGE, no_console));
    }

    #[test]
    fn requester_in_front_itself_means_the_user_is_waiting() {
        assert!(user_is_waiting(Some(SSH), SSH, [], no_console));
    }

    #[test]
    fn unrelated_program_in_front_means_the_request_comes_from_the_background() {
        assert!(!user_is_waiting(Some(999), SSH, LINEAGE, no_console));
    }

    #[test]
    fn nothing_in_front_is_not_waiting() {
        assert!(!user_is_waiting(None, SSH, LINEAGE, no_console));
    }

    #[test]
    fn a_match_in_the_lineage_never_probes_the_console() {
        for front in [SSH, 400, 200] {
            let console = FakeConsoleProbe::answering(false);
            assert!(user_is_waiting(Some(front), SSH, LINEAGE, console.probe()));
            assert_eq!(
                console.calls.get(),
                0,
                "(front {front}, in the lineage): expected no console probe | received: {} calls",
                console.calls.get()
            );
        }
    }

    #[test]
    fn nothing_in_front_reads_neither_the_lineage_nor_the_console() {
        let console = FakeConsoleProbe::answering(true);
        let read = Cell::new(0);
        let lineage = LINEAGE.into_iter().inspect(|_| read.set(read.get() + 1));
        assert!(!user_is_waiting(None, SSH, lineage, console.probe()));
        assert_eq!(
            (read.get(), console.calls.get()),
            (0, 0),
            "(no window in front): expected (ancestors read, console probes) (0, 0)"
        );
    }

    #[test]
    fn the_lineage_is_read_only_up_to_the_process_in_front() {
        let read = Cell::new(0);
        let lineage = LINEAGE.into_iter().inspect(|_| read.set(read.get() + 1));
        assert!(user_is_waiting(Some(400), SSH, lineage, no_console));
        assert_eq!(
            read.get(),
            1,
            "(front is the parent): expected 1 ancestor read | received: {}",
            read.get()
        );
    }

    #[test]
    fn the_console_is_probed_once_when_nothing_in_the_lineage_is_in_front() {
        let console = FakeConsoleProbe::answering(false);
        assert!(!user_is_waiting(Some(999), SSH, LINEAGE, console.probe()));
        assert_eq!(
            console.calls.get(),
            1,
            "(unrelated front): expected 1 console probe | received: {}",
            console.calls.get()
        );
    }

    fn request_from(origin: Origin, process: Option<u32>) -> PromptRequest {
        PromptRequest {
            version: PROTOCOL_VERSION,
            id: "attention-1".into(),
            ask: Ask::Confirm,
            subject: Subject::SshKey {
                name: "work".into(),
                fingerprint: "SHA256:abc".into(),
                algorithm: "ED25519".into(),
                source: KeySource::File,
            },
            action: Action::SshSignature { namespace: "git".into() },
            origin,
            process: process.map(|pid| Process {
                pid,
                name: "ssh.exe".into(),
                executable: None,
                ancestors: Vec::new(),
                working_directory: None,
            }),
            retention: None,
            burst_seconds: None,
            code_source: None,
            quick_unlock: None,
            quick_unlock_notice: None,
            vault: None,
            unapproved_source: None,
            pin_tries_left: None,
            pin_device_may_lack_key: false,
            timeout_ms: 60_000,
            sign_session: None,
        }
    }

    #[test]
    fn a_local_requester_is_followed_by_its_process_id() {
        assert_eq!(requester_to_follow(&request_from(Origin::Local, Some(SSH))), Some(SSH));
        assert_eq!(requester_to_follow(&request_from(Origin::Local, None)), None);
    }

    #[test]
    fn a_process_id_from_wsl_or_another_host_is_not_a_windows_process() {
        let wsl = Origin::Wsl { distribution: Some("Ubuntu".into()) };
        assert_eq!(
            requester_to_follow(&request_from(wsl, Some(SSH))),
            None,
            "(origin wsl): expected no process to follow | received: its Linux process id"
        );
        let forwarded = Origin::Forwarded {
            host: None,
            host_key_fingerprint: "SHA256:host".into(),
            through: Vec::new(),
        };
        assert_eq!(requester_to_follow(&request_from(forwarded, Some(SSH))), None);
    }

    #[test]
    fn a_requester_in_a_container_is_not_followed() {
        let container = Origin::Container {
            container: Some("docker 3f2a9c1d4e5b".into()),
            namespace: Some("user:[4026532456]".into()),
        };
        assert_eq!(
            requester_to_follow(&request_from(container, Some(SSH))),
            None,
            "(origin container): expected no process to follow | received: its host process id"
        );
    }

    #[test]
    fn terminal_that_hosts_the_console_of_the_requester_means_the_user_is_waiting() {
        // Windows Terminal (999) is not among the parents of `ssh`: Explorer started the shell.
        assert!(user_is_waiting(Some(999), SSH, LINEAGE, || true));
    }
}
