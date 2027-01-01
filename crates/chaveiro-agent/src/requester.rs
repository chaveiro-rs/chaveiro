// SPDX-License-Identifier: GPL-3.0-or-later

//! Who is on the other end of a connection, for the dialog, the audit log and burst grants.

use chaveiro_core::burst::{Ancestor, Lineage, ProcessIdentity, ProcessSystem, TerminalSession};
use chaveiro_core::wsl_hello::{Hello, HelloProcess};
use chaveiro_peercred::{Isolation, Peer, ProcessInfo};
use chaveiro_prompt_proto::Process;
use chaveiro_ssh::agent::{ContainerPeer, DirectorySource, Requester, WorkingDirectory};

/// How many ancestors are read. Enough to reach the terminal or the editor behind a
/// `git` that started `ssh`, and short enough to show.
const ANCESTOR_LIMIT: usize = 8;

/// Describes the peer of an accepted connection. A peer that already exited, or that
/// cannot be read, is an anonymous requester: it still gets its dialog, without a process
/// line and without the burst option.
///
/// A peer in other namespaces than the agent's carries [`Requester::container`], whether or
/// not its process could be read.
#[must_use]
pub fn requester_of(peer: &Peer) -> Requester {
    let container = container_of(&peer.isolation());
    match peer.process() {
        Ok(process) => {
            let ancestors = process.ancestors(ANCESTOR_LIMIT);
            Requester { container, ..describe(&process, &ancestors) }
        }
        Err(_) => Requester { container, ..Requester::default() },
    }
}

/// The requester of a client the system could not identify.
///
/// On Linux that includes a client whose PID this PID namespace cannot name, which is in
/// another namespace than the agent's: it is as much a container request as one whose links
/// were read. Elsewhere nothing says where it runs, as before.
#[must_use]
pub fn unidentified_requester() -> Requester {
    Requester {
        container: cfg!(target_os = "linux").then(ContainerPeer::default),
        ..Requester::default()
    }
}

/// What the agent knows of a peer in other namespaces, or `None` for one in its own.
///
/// A peer whose namespaces could not be read (it exited, `hidepid` hides it, it is not
/// dumpable) is not shown to be on the host, and `local` is the origin of a program that is.
/// It is treated as a container, which only a key that allows `container` answers. The
/// price is that a program that forbids being inspected is refused where a local key is
/// expected; the other way round, one in a container could pass for local by hiding itself.
fn container_of(isolation: &Isolation) -> Option<ContainerPeer> {
    match isolation {
        Isolation::Shared => None,
        Isolation::Separate { namespaces, container } => Some(ContainerPeer {
            name: container.as_ref().map(ToString::to_string),
            namespace: namespaces.first().map(ToString::to_string),
        }),
        Isolation::Unreadable { .. } => Some(ContainerPeer::default()),
        // A kind of result a newer peercred reports: unknown is not shown to be local.
        _ => Some(ContainerPeer::default()),
    }
}

/// Builds the requester from a process and its ancestors, nearest first.
#[must_use]
pub fn describe(process: &ProcessInfo, ancestors: &[ProcessInfo]) -> Requester {
    let identity =
        |info: &ProcessInfo| ProcessIdentity { pid: info.process_id, start_time: info.start_time };
    Requester {
        process: Some(Process {
            pid: process.process_id,
            name: process.name.clone(),
            executable: process.executable.as_ref().map(|path| path.display().to_string()),
            ancestors: ancestors.iter().map(|ancestor| ancestor.name.clone()).collect(),
            working_directory: None,
        }),
        lineage: Some(Lineage {
            system: ProcessSystem::Host,
            process: identity(process),
            process_group: process.process_group_id,
            session: session_of(process),
            ancestors: ancestors
                .iter()
                .map(|ancestor| Ancestor {
                    identity: identity(ancestor),
                    process_group: ancestor.process_group_id,
                    session: session_of(ancestor),
                    name: ancestor.name.clone(),
                })
                .collect(),
        }),
        is_ssh_client: is_ssh_client_name(&process.name),
        distribution: None,
        // The process itself, not an ancestor: Git starts `ssh-keygen` without changing its
        // directory, while a shell or an editor above it may sit in another folder, and
        // showing that one would present a guess as the repository.
        working_directory: Some(WorkingDirectory::from_source(ProcessDirectory(process.clone()))),
        container: None,
    }
}

/// The terminal session of a process of this system. Windows numbers its logon sessions, and
/// those say nothing about terminals.
fn session_of(process: &ProcessInfo) -> TerminalSession {
    if cfg!(windows) {
        TerminalSession::NotOnThisSystem
    } else {
        TerminalSession::read(process.session_id, process.has_controlling_terminal)
    }
}

/// The directory of a process, read from the system when a dialog asks for it.
#[derive(Debug)]
struct ProcessDirectory(ProcessInfo);

impl DirectorySource for ProcessDirectory {
    fn read(&self) -> Option<String> {
        // A process that exited, another user's, or a protected one has none to show.
        self.0.working_directory().ok().map(|path| path.to_string_lossy().into_owned())
    }
}

/// Describes the client a WSL connection speaks for, from the hello the relay sent.
///
/// Everything here is what the listener inside WSL claims, already bounded and cleaned by
/// [`Hello::decode`]. It is shown and recorded, and it scopes burst grants to the claimed
/// process tree, under the `wsl` origin that the key had to allow anyway.
#[must_use]
pub fn requester_from_hello(hello: &Hello) -> Requester {
    let Some(process) = &hello.process else {
        return Requester { distribution: hello.distribution.clone(), ..Requester::default() };
    };
    let identity = |claimed: &HelloProcess| ProcessIdentity {
        pid: claimed.pid,
        start_time: claimed.start_time,
    };
    Requester {
        process: Some(Process {
            pid: process.pid,
            name: process.name.clone(),
            executable: process.executable.clone(),
            ancestors: hello.ancestors.iter().map(|ancestor| ancestor.name.clone()).collect(),
            working_directory: None,
        }),
        lineage: Some(Lineage {
            system: ProcessSystem::Wsl(hello.distribution.clone()),
            process: identity(process),
            process_group: process.process_group,
            session: TerminalSession::read(process.session, process.has_terminal),
            ancestors: hello
                .ancestors
                .iter()
                .map(|ancestor| Ancestor {
                    identity: identity(ancestor),
                    process_group: ancestor.process_group,
                    session: TerminalSession::read(ancestor.session, ancestor.has_terminal),
                    name: ancestor.name.clone(),
                })
                .collect(),
        }),
        is_ssh_client: is_ssh_client_name(&process.name),
        distribution: hello.distribution.clone(),
        working_directory: process.working_directory.clone().map(WorkingDirectory::claimed),
        // What the relay's hello claims is bounded by the `wsl` origin the key allowed
        // anyway; Linux namespaces do not describe a process of another system.
        container: None,
    }
}

/// Whether an executable name is the OpenSSH client, which may be relaying a request for
/// a remote host rather than asking for itself.
fn is_ssh_client_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name) == "ssh"
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chaveiro_peercred::{Container, DifferingNamespace, NamespaceKind};
    use chaveiro_platform::ipc::{Listener, Stream};
    use chaveiro_platform::paths::{Endpoint, Paths};

    use super::*;

    fn process(process_id: u32, name: &str) -> ProcessInfo {
        ProcessInfo {
            process_id,
            parent_process_id: Some(process_id - 1),
            name: name.to_owned(),
            executable: Some(PathBuf::from("/usr/bin").join(name)),
            command_line: None,
            start_time: Some(u64::from(process_id) * 10),
            process_group_id: Some(7),
            session_id: Some(1),
            has_controlling_terminal: Some(true),
        }
    }

    #[test]
    fn requester_carries_the_process_its_ancestors_and_its_lineage() {
        let requester = describe(&process(30, "ssh"), &[process(29, "git"), process(28, "bash")]);
        let shown = requester.process.unwrap();
        assert_eq!((shown.pid, shown.name.as_str()), (30, "ssh"));
        assert_eq!(PathBuf::from(shown.executable.unwrap()), PathBuf::from("/usr/bin").join("ssh"));
        assert_eq!(shown.ancestors, ["git", "bash"]);

        let session = if cfg!(windows) {
            TerminalSession::NotOnThisSystem
        } else {
            TerminalSession::Read { id: 1, has_terminal: true }
        };
        let lineage = requester.lineage.unwrap();
        assert_eq!(lineage.process, ProcessIdentity { pid: 30, start_time: Some(300) });
        assert_eq!(lineage.process_group, Some(7));
        assert_eq!(lineage.session, session);
        assert_eq!(
            lineage.ancestors,
            [
                Ancestor {
                    identity: ProcessIdentity { pid: 29, start_time: Some(290) },
                    process_group: Some(7),
                    session,
                    name: "git".to_owned()
                },
                Ancestor {
                    identity: ProcessIdentity { pid: 28, start_time: Some(280) },
                    process_group: Some(7),
                    session,
                    name: "bash".to_owned()
                }
            ]
        );
        assert!(requester.is_ssh_client);
    }

    fn claimed(pid: u32, name: &str) -> HelloProcess {
        HelloProcess {
            pid,
            name: name.to_owned(),
            executable: Some(format!("/usr/bin/{name}")),
            start_time: Some(u64::from(pid) * 10),
            process_group: Some(7),
            session: Some(1),
            has_terminal: Some(true),
            working_directory: None,
        }
    }

    #[test]
    fn a_hello_that_names_a_directory_makes_it_the_requesters_folder() {
        let client = HelloProcess {
            working_directory: Some("/home/ana/chaveiro".to_owned()),
            ..claimed(30, "ssh-keygen")
        };
        let hello = Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            process: Some(client),
            ancestors: vec![claimed(29, "git")],
            ..Hello::default()
        };
        let requester = requester_from_hello(&hello);
        assert_eq!(
            requester.working_directory.unwrap().read().as_deref(),
            Some("/home/ana/chaveiro")
        );
        // The dialog's process line is built later, from this and the action.
        assert_eq!(requester.process.unwrap().working_directory, None);

        let without = Hello { process: Some(claimed(30, "ssh-keygen")), ..hello };
        assert_eq!(requester_from_hello(&without).working_directory, None);
    }

    #[test]
    fn a_process_that_is_not_the_one_described_has_no_folder() {
        // The PID is this process's, the start time is not: a reused PID reads as none.
        let mut impostor = process(std::process::id(), "ssh-keygen");
        impostor.start_time = Some(1);
        let requester = describe(&impostor, &[process(1, "git")]);
        assert_eq!(requester.working_directory.unwrap().read(), None);
    }

    #[test]
    fn a_hello_describes_the_claimed_process_its_tree_and_distribution() {
        let hello = Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            process: Some(claimed(30, "ssh")),
            ancestors: vec![claimed(29, "git"), claimed(28, "bash")],
            ..Hello::default()
        };
        let requester = requester_from_hello(&hello);
        assert_eq!(requester.distribution.as_deref(), Some("Ubuntu"));
        assert!(requester.is_ssh_client);
        let shown = requester.process.unwrap();
        assert_eq!((shown.pid, shown.name.as_str()), (30, "ssh"));
        assert_eq!(shown.executable.as_deref(), Some("/usr/bin/ssh"));
        assert_eq!(shown.ancestors, ["git", "bash"]);
        let lineage = requester.lineage.unwrap();
        assert_eq!(lineage.process, ProcessIdentity { pid: 30, start_time: Some(300) });
        assert_eq!(lineage.system, ProcessSystem::Wsl(Some("Ubuntu".to_owned())));
        assert_eq!(lineage.process_group, Some(7));
        let ancestors: Vec<(u32, Option<u32>, &str)> = lineage
            .ancestors
            .iter()
            .map(|ancestor| (ancestor.identity.pid, ancestor.process_group, ancestor.name.as_str()))
            .collect();
        assert_eq!(ancestors, [(29, Some(7), "git"), (28, Some(7), "bash")]);
        // The claim is of Linux processes, whatever the agent runs on.
        let session = TerminalSession::Read { id: 1, has_terminal: true };
        assert_eq!(lineage.session, session);
        assert!(lineage.ancestors.iter().all(|ancestor| ancestor.session == session));
    }

    #[test]
    fn a_hello_without_a_process_names_only_the_distribution() {
        let hello = Hello {
            version: chaveiro_core::wsl_hello::HELLO_VERSION,
            distribution: Some("Debian".to_owned()),
            ..Hello::default()
        };
        assert_eq!(
            requester_from_hello(&hello),
            Requester { distribution: Some("Debian".to_owned()), ..Requester::default() }
        );
    }

    #[test]
    fn only_the_openssh_client_counts_as_an_ssh_client() {
        for name in ["ssh", "SSH.EXE", "ssh.exe"] {
            assert!(is_ssh_client_name(name), "name {name}");
        }
        for name in ["ssh-keygen", "ssh-add", "sshd", "git", "ssh.exe.bak", ""] {
            assert!(!is_ssh_client_name(name), "name {name}");
        }
        assert!(!describe(&process(30, "ssh-keygen"), &[]).is_ssh_client);
    }

    fn separate(namespaces: &[(NamespaceKind, u64)], container: Option<Container>) -> Isolation {
        Isolation::Separate {
            namespaces: namespaces
                .iter()
                .map(|&(kind, inode)| DifferingNamespace { kind, inode })
                .collect(),
            container,
        }
    }

    #[test]
    fn a_peer_in_the_agents_namespaces_is_not_a_container_request() {
        assert_eq!(container_of(&Isolation::Shared), None);
    }

    #[test]
    fn a_peer_in_other_namespaces_names_its_container_and_its_first_differing_namespace() {
        let docker = Container {
            runtime: "docker",
            id: "3f2a9c1d4e5b6a7988c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2".to_owned(),
        };
        let isolation = separate(
            &[(NamespaceKind::User, 4_026_532_456), (NamespaceKind::Mount, 4_026_532_457)],
            Some(docker),
        );
        assert_eq!(
            container_of(&isolation),
            Some(ContainerPeer {
                name: Some("docker 3f2a9c1d4e5b".to_owned()),
                namespace: Some("user:[4026532456]".to_owned()),
            })
        );
        // A runtime this build does not know leaves the container unnamed, not the peer local.
        assert_eq!(
            container_of(&separate(&[(NamespaceKind::Pid, 7)], None)),
            Some(ContainerPeer { name: None, namespace: Some("pid:[7]".to_owned()) })
        );
    }

    #[test]
    fn a_peer_whose_namespaces_could_not_be_read_is_a_container_request_with_nothing_to_show() {
        let unreadable = Isolation::Unreadable {
            reason: "(/proc/9/ns/user): expected the namespace of the peer | received: denied"
                .to_owned(),
        };
        assert_eq!(container_of(&unreadable), Some(ContainerPeer::default()));
    }

    #[test]
    fn a_client_the_system_could_not_identify_is_a_container_request_only_on_linux() {
        let requester = unidentified_requester();
        assert_eq!(requester.process, None);
        assert_eq!(
            requester.container,
            cfg!(target_os = "linux").then(ContainerPeer::default),
            "(unidentified client): expected a container request on Linux, none elsewhere"
        );
    }

    /// A connection this process makes to itself: the accepted end is `server`. The socket
    /// directory is removed when it is dropped.
    struct SelfConnection {
        endpoint: Endpoint,
        server: Stream,
        _client: Stream,
        _listener: Listener,
    }

    impl SelfConnection {
        fn open(label: &str) -> Self {
            let name = format!("chaveiro-agent-test-{label}-{}", std::process::id());
            let endpoint = if cfg!(windows) {
                Endpoint::NamedPipe(name)
            } else {
                Endpoint::UnixSocket(Paths::sandbox_base_directory().join(name).join("test.sock"))
            };
            let listener = Listener::bind(&endpoint).unwrap();
            let client = Stream::connect(&endpoint).unwrap();
            let server = listener.accept().unwrap();
            Self { endpoint, server, _client: client, _listener: listener }
        }
    }

    impl Drop for SelfConnection {
        fn drop(&mut self) {
            if let Endpoint::UnixSocket(path) = &self.endpoint {
                // The listener is dropped after this, and removes its socket file: the
                // directory is what is left.
                let _ = std::fs::remove_file(path);
                let _ = std::fs::remove_dir_all(path.parent().unwrap());
            }
        }
    }

    #[test]
    fn this_process_is_described_through_a_real_connection() {
        let connection = SelfConnection::open("requester");
        let requester = requester_of(&connection.server.peer().unwrap());
        let shown =
            requester.process.expect("expected this process to be readable | received: none");
        assert_eq!(shown.pid, std::process::id());
        assert!(!shown.name.is_empty());
        assert_eq!(requester.lineage.unwrap().process.pid, std::process::id());
        // The folder is read on request, from the system, for the process behind the peer.
        let folder = requester
            .working_directory
            .expect("expected a folder source | received: none")
            .read()
            .expect("expected this process's directory | received: none");
        assert_eq!(
            std::path::Path::new(&folder).canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap(),
            "(folder): expected this process's current directory"
        );
        assert_eq!(requester.container, None, "(container): expected none for a peer on the host");
    }
}
