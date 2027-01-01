// SPDX-License-Identifier: GPL-3.0-or-later

//! The ssh-agent listener.

use std::io::{self, Write};
use std::sync::Arc;

use chaveiro_core::wsl_hello::{Hello, Refusal};
use chaveiro_platform::ipc::{Listener, Stream, is_this_user};
use chaveiro_ssh::agent::{Agent, Requester};
use chaveiro_ssh::origin::Transport;
use chaveiro_ssh_parse::read_frame;
use zeroize::Zeroizing;

use crate::acceptor::accept_each;
use crate::diagnostics;
use crate::requester::{requester_from_hello, requester_of, unidentified_requester};
use crate::wsl_listeners::{Admission, WslListeners};

/// Connections served at once. `ssh -A` holds one per forwarded session, so the limit is
/// generous.
pub(crate) const MAX_CONNECTIONS: usize = 128;

/// Accepts connections on `listener` until it fails for good, serving each on its own
/// thread. `transport` is how every connection of this listener is classified.
pub(crate) fn serve(
    listener: &Listener,
    transport: Transport,
    agent: &Arc<Agent>,
    wsl_listeners: &Arc<WslListeners>,
) -> io::Error {
    let agent = Arc::clone(agent);
    let wsl_listeners = Arc::clone(wsl_listeners);
    accept_each(listener, "agent-connection", MAX_CONNECTIONS, move |stream| {
        serve_connection(stream, transport, &agent, &wsl_listeners, &|| false);
    })
}

/// Serves one client until it disconnects or sends something that is not a frame. A question
/// open for it closes when `ended` says that the agent is ending the connection.
pub(crate) fn serve_connection(
    mut stream: Stream,
    transport: Transport,
    agent: &Agent,
    wsl_listeners: &WslListeners,
    ended: &dyn Fn() -> bool,
) {
    // A client that leaves in the middle of a request may have sent part of a private key.
    let mut body = Zeroizing::new(Vec::new());
    let mut reply = Vec::new();
    // Whether `body` already holds the first request, read while looking for a hello.
    let (requester, mut first_request_read) = match transport {
        // Identify the peer before anything else: the record is taken at connect time.
        Transport::Local => match identify_local_client(&stream) {
            Some(requester) => (requester, false),
            None => return,
        },
        // The peer of this pipe is the relay; the client is the one its hello names.
        Transport::Wsl => match wsl_requester(&mut stream, &mut body, wsl_listeners) {
            WslClient::Serve(requester, first_request_read) => (*requester, first_request_read),
            WslClient::Refused(message) => {
                refuse_wsl_client(&mut stream, &mut body, &message);
                return;
            }
            WslClient::Closed => return,
        },
    };
    let mut connection = agent.connect(transport, requester);
    while std::mem::take(&mut first_request_read)
        || matches!(read_frame(&mut stream, &mut body), Ok(true))
    {
        reply.clear();
        connection.handle(&mut body, &mut reply, &|| stream.peer_has_hung_up() || ended());
        // What signing left on the stack below this frame: key schedules, parsed keys.
        chaveiro_core::secret::scrub_stack();
        if stream.write_all(&reply).is_err() {
            break;
        }
    }
}

/// Describes the client of an accepted connection to the agent's own socket, or `None` when
/// it is not to be served: a client of another user than the agent's. A client the system
/// cannot identify is not taken for a program on this computer: see
/// [`unidentified_requester`].
///
/// The socket's directory keeps other users out, but not root, and a socket handed to a
/// container reaches it with whatever user the container maps. The user id the kernel
/// recorded when the client connected is the second check. On Windows the pipe's access list
/// names the current user alone and rejects remote clients, which is the whole of that check.
fn identify_local_client(stream: &Stream) -> Option<Requester> {
    let Ok(peer) = stream.peer() else {
        return Some(unidentified_requester());
    };
    if !is_this_user(peer.user_id()) {
        diagnostics::warning(format_args!(
            "a connection to the agent was closed: expected a client of this user | \
             received: user id {:?} (pid {})",
            peer.user_id(),
            peer.process_id()
        ));
        return None;
    }
    Some(requester_of(&peer))
}

/// What the first frame of a connection on the WSL pipe makes of it.
enum WslClient {
    /// Serve it as this requester. The flag says that the frame was the first request of a
    /// client without a hello, already read.
    Serve(Box<Requester>, bool),
    /// Turn it away for this reason, which the relay is to hear.
    Refused(String),
    /// Close it without a word: it closed, or its hello cannot be read.
    Closed,
}

/// Reads the first frame of a connection on the WSL pipe.
///
/// A hello names the client and the version of the listener that sent it. Anything else is
/// the first request of an anonymous client, from a relay that sends no hello, such as
/// `npiperelay` behind `socat`.
fn wsl_requester(
    stream: &mut Stream,
    body: &mut Vec<u8>,
    wsl_listeners: &WslListeners,
) -> WslClient {
    if !matches!(read_frame(stream, body), Ok(true)) {
        return WslClient::Closed;
    }
    if !Hello::starts(body) {
        return WslClient::Serve(Box::default(), true);
    }
    match Hello::decode(body) {
        Ok(hello) => match wsl_listeners.admit(&hello) {
            Admission::Serve => WslClient::Serve(Box::new(requester_from_hello(&hello)), false),
            Admission::Refuse(message) => WslClient::Refused(message),
        },
        Err(error) => {
            diagnostics::warning(format_args!("a WSL connection was closed: {error}"));
            WslClient::Closed
        }
    }
}

/// Answers the first request of a refused connection with the reason, then ends it. The
/// relay sends that request right behind the hello, and reads the answer to it: waiting for
/// the request is what keeps the reason from being lost to a close the relay has not read
/// up to yet. A client that sends nothing is closed all the same when it hangs up.
fn refuse_wsl_client(stream: &mut Stream, body: &mut Vec<u8>, message: &str) {
    if !matches!(read_frame(stream, body), Ok(true)) {
        return;
    }
    let mut frame = Vec::new();
    chaveiro_ssh_parse::wire::Writer::new(&mut frame).string(&Refusal::frame_body(message));
    let _ = stream.write_all(&frame);
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Read;
    use std::sync::Mutex;
    use std::thread;

    use chaveiro_core::engine::Prompter;
    use chaveiro_core::wsl_hello::{HELLO_VERSION, HelloProcess};
    use chaveiro_platform::paths::Endpoint;
    use chaveiro_prompt_proto as proto;
    use chaveiro_proto::WslCompatibility;
    use chaveiro_ssh::agent::{Approver, AskOutcome};
    use chaveiro_ssh_parse::wire::{Reader, Writer};

    use super::*;
    use crate::daemon::tests::Sandbox;
    use crate::daemon::{Daemon, Replacements};
    use crate::test_support::freed_memory::unwiped_copies_freed;
    use crate::test_support::wait_until;

    const PASSPHRASE: &str = "correct horse battery staple";

    /// Approves with the passphrase of the key fixtures and keeps every request it was
    /// shown, so a test can check what the dialog would have said.
    #[derive(Clone, Default)]
    struct RecordingApprover {
        shown: Arc<Mutex<Vec<proto::PromptRequest>>>,
    }

    impl RecordingApprover {
        fn shown(&self) -> Vec<proto::PromptRequest> {
            self.shown.lock().unwrap().clone()
        }
    }

    impl Approver for RecordingApprover {
        fn available(&self) -> Prompter {
            Prompter::Graphical
        }

        fn ask(
            &self,
            request: &proto::PromptRequest,
            _cancelled: &dyn Fn() -> bool,
            respond: &mut dyn FnMut(proto::PromptResponse) -> proto::Verdict,
        ) -> AskOutcome {
            self.shown.lock().unwrap().push(request.clone());
            respond(proto::PromptResponse {
                id: request.id.clone(),
                decision: proto::Decision::Approve,
                secret: Some(proto::Secret::new(PASSPHRASE.to_owned())),
                retention: None,
                burst: false,
                quick_unlock: None,
                sign_session: false,
            });
            AskOutcome::Answered
        }
    }

    const WSL_KEY_CONFIG: &str =
        "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\norigins = [\"wsl\"]\n";

    /// A daemon whose dialogs `approver` answers, and the endpoint of its WSL listener. On
    /// Windows that is the daemon's own pipe; elsewhere the daemon opens none, so the test
    /// serves one with the daemon's agent.
    fn daemon_with_wsl_endpoint(
        sandbox: &Sandbox,
        approver: &RecordingApprover,
    ) -> (Daemon, Endpoint) {
        daemon_of_version(sandbox, approver, None)
    }

    /// [`daemon_with_wsl_endpoint`] for a daemon that takes `version` for its own, to play
    /// an agent of another release than the listener it is shown.
    fn daemon_of_version(
        sandbox: &Sandbox,
        approver: &RecordingApprover,
        version: Option<&str>,
    ) -> (Daemon, Endpoint) {
        let replacements = Replacements {
            approver: Some(Box::new(approver.clone())),
            version: version.map(str::to_owned),
            ..Replacements::default()
        };
        let daemon = Daemon::start_replacing(&sandbox.options, replacements).unwrap();
        let endpoint = sandbox.options.paths.wsl.clone().unwrap_or_else(|| {
            let Endpoint::UnixSocket(agent) = &sandbox.options.paths.agent else {
                panic!("(agent endpoint): expected a Unix socket off Windows");
            };
            let endpoint = Endpoint::UnixSocket(agent.with_file_name("wsl.sock"));
            let listener = Listener::bind(&endpoint).unwrap();
            let agent = Arc::clone(daemon.agent());
            let wsl_listeners = Arc::clone(&daemon.state().wsl_listeners);
            thread::spawn(move || serve(&listener, Transport::Wsl, &agent, &wsl_listeners));
            endpoint
        });
        (daemon, endpoint)
    }

    fn write_frame(stream: &mut Stream, body: &[u8]) {
        let mut frame = Vec::new();
        Writer::new(&mut frame).string(body);
        stream.write_all(&frame).unwrap();
    }

    fn read_reply(stream: &mut Stream) -> Vec<u8> {
        let mut reply = Vec::new();
        assert!(
            read_frame(stream, &mut reply).unwrap(),
            "(reply): expected a frame | received: end"
        );
        reply
    }

    /// Asks for the keys, then for a file signature with the first one.
    fn list_and_sign(stream: &mut Stream) -> Vec<u8> {
        write_frame(stream, &[11]);
        let identities = read_reply(stream);
        let mut reader = Reader::new(&identities);
        assert_eq!(reader.u8("type").unwrap(), 12, "(reply): expected IDENTITIES_ANSWER 12");
        assert_eq!(reader.u32("count").unwrap(), 1);
        let key = reader.string("blob").unwrap().to_vec();

        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        let mut sign = Vec::new();
        Writer::new(&mut sign).u8(13).string(&key).string(&data).u32(0);
        write_frame(stream, &sign);
        read_reply(stream)
    }

    fn last_audit_record(sandbox: &Sandbox) -> String {
        let audit = fs::read_to_string(sandbox.options.paths.audit_log()).unwrap();
        audit.lines().last().unwrap_or_default().to_owned()
    }

    /// Regression: the buffer of a request was wiped only once the whole request had come, so
    /// an `ssh-add` that died while it sent a key left what it had sent in freed memory.
    #[test]
    fn no_request_leaves_its_bytes_in_freed_memory() {
        const KEY: &[u8] = b"private half sent by ssh-add";
        let sandbox = Sandbox::new("request-wipe", WSL_KEY_CONFIG);
        let (daemon, _) = daemon_with_wsl_endpoint(&sandbox, &RecordingApprover::default());
        let (agent, listeners) = (daemon.agent(), &daemon.state().wsl_listeners);
        // SSH_AGENTC_ADD_IDENTITY, and a type this agent does not know.
        for (case, kind, announced) in
            [("whole", 17, KEY.len() + 1), ("unknown", 200, KEY.len() + 1), ("cut-off", 17, 4096)]
        {
            let endpoint = match &sandbox.options.paths.agent {
                Endpoint::UnixSocket(agent) => Endpoint::UnixSocket(agent.with_file_name(case)),
                Endpoint::NamedPipe(agent) => Endpoint::NamedPipe(format!("{agent}-{case}")),
            };
            let listener = Listener::bind(&endpoint).unwrap();
            // Connected before it can hang up: a pipe closed before `accept` is never accepted.
            let mut stream = Stream::connect(&endpoint).unwrap();
            let accepted = listener.accept().unwrap();
            let client = thread::spawn(move || {
                let mut sent = u32::try_from(announced).unwrap().to_be_bytes().to_vec();
                sent.push(kind);
                sent.extend_from_slice(KEY);
                stream.write_all(&sent).unwrap();
                if announced == KEY.len() + 1 {
                    assert_eq!(read_reply(&mut stream), [5], "(reply): expected FAILURE 5");
                }
            });

            let found = unwiped_copies_freed(KEY, || {
                serve_connection(accepted, Transport::Local, agent, listeners, &|| false);
            });

            client.join().unwrap();
            assert_eq!(found, 0, "({case}): expected no unwiped copy | received: {found}");
        }
    }

    #[test]
    fn a_wsl_client_is_shown_and_recorded_as_its_hello_describes_it() {
        let sandbox = Sandbox::new("wsl-hello", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (_daemon, endpoint) = daemon_with_wsl_endpoint(&sandbox, &approver);
        let claimed = |pid, name: &str| HelloProcess {
            pid,
            name: name.to_owned(),
            executable: Some(format!("/usr/bin/{name}")),
            start_time: Some(99),
            process_group: Some(pid),
            session: Some(4100),
            has_terminal: Some(true),
            working_directory: None,
        };
        let client = HelloProcess {
            working_directory: Some("/home/ana/projects/chaveiro".to_owned()),
            ..claimed(4242, "ssh-keygen")
        };
        let hello = Hello {
            version: HELLO_VERSION,
            distribution: Some("Ubuntu".to_owned()),
            listener_version: None,
            process: Some(client),
            ancestors: vec![claimed(4200, "git"), claimed(4100, "bash")],
        };

        let mut stream = Stream::connect(&endpoint).unwrap();
        write_frame(&mut stream, &hello.encode().unwrap());
        let reply = list_and_sign(&mut stream);
        assert_eq!(reply[0], 14, "(reply): expected SIGN_RESPONSE 14 | received: {reply:?}");

        let shown = approver.shown();
        assert_eq!(shown.len(), 1, "received: {shown:?}");
        assert_eq!(shown[0].origin, proto::Origin::Wsl { distribution: Some("Ubuntu".into()) });
        let process = shown[0].process.clone().unwrap();
        assert_eq!((process.pid, process.name.as_str()), (4242, "ssh-keygen"));
        assert_eq!(process.ancestors, ["git", "bash"]);
        // A signature from WSL names the folder its hello claimed, for the dialog only.
        assert_eq!(process.working_directory.as_deref(), Some("/home/ana/projects/chaveiro"));
        // The client is not an ssh client and sent no bind: a file signature from WSL.
        let record = last_audit_record(&sandbox);
        assert!(record.contains(r#""origin":"wsl:Ubuntu""#), "received: {record}");
        assert!(record.contains(r#""name":"ssh-keygen""#), "received: {record}");
        assert!(record.contains(r#""outcome":"allowed""#), "received: {record}");
    }

    #[test]
    fn a_wsl_client_without_a_hello_is_served_anonymously() {
        let sandbox = Sandbox::new("wsl-anonymous", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (_daemon, endpoint) = daemon_with_wsl_endpoint(&sandbox, &approver);

        let mut stream = Stream::connect(&endpoint).unwrap();
        let reply = list_and_sign(&mut stream);
        assert_eq!(reply[0], 14, "(reply): expected SIGN_RESPONSE 14 | received: {reply:?}");

        let shown = approver.shown();
        assert_eq!(shown[0].origin, proto::Origin::Wsl { distribution: None });
        // Not the relay's process: whoever connected is not who asked.
        assert_eq!(shown[0].process, None);
        let record = last_audit_record(&sandbox);
        assert!(record.contains(r#""origin":"wsl""#), "received: {record}");
        assert!(!record.contains(r#""process""#), "received: {record}");
    }

    /// What a signature from `ssh-keygen -Y sign` through the agent socket came to.
    #[cfg(target_os = "linux")]
    struct KeygenRun {
        signed: bool,
        stderr: String,
    }

    /// Runs `ssh-keygen -Y sign` for the sandbox's key against its agent socket, in a new
    /// user namespace when `wrapper` is `["unshare", "-Ur"]`: the process a rootless
    /// container starts, with the user's own uid.
    #[cfg(target_os = "linux")]
    fn keygen_sign(sandbox: &Sandbox, wrapper: &[&str]) -> KeygenRun {
        use std::process::{Command, Stdio};

        let Endpoint::UnixSocket(socket) = &sandbox.options.paths.agent else {
            panic!("(agent endpoint): expected a Unix socket on Linux");
        };
        // The agent holds the private half: `-U` reads only the public half from the file.
        let public_key = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../chaveiro-ssh/tests/fixtures/id_ed25519.pub");
        let mut command = match wrapper.split_first() {
            Some((program, arguments)) => {
                let mut command = Command::new(program);
                command.args(arguments).arg("ssh-keygen");
                command
            }
            None => Command::new("ssh-keygen"),
        };
        let mut child = command
            .args(["-Y", "sign", "-n", "git", "-U", "-f"])
            .arg(public_key)
            // The only agent this process may reach: a test never meets the user's own.
            .env("SSH_AUTH_SOCK", socket)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Fails when ssh-keygen gave up before reading it; its exit status tells that.
        let _ = child.stdin.take().unwrap().write_all(b"data to sign\n");
        let output = child.wait_with_output().unwrap();
        KeygenRun {
            signed: output.status.success(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    /// Whether `unshare -Ur` can make a user namespace here, with no root and no runtime, for
    /// `ssh-keygen` to run in. Where it cannot, the test prints why and passes, unless
    /// `CHAVEIRO_TEST_USER_NAMESPACES` is set, as on CI.
    #[cfg(target_os = "linux")]
    fn ssh_keygen_runs_in_a_user_namespace() -> bool {
        let output = std::process::Command::new("unshare")
            .args(["-Ur", "sh", "-c", "command -v ssh-keygen"])
            .output();
        if output.as_ref().is_ok_and(|output| output.status.success()) {
            return true;
        }
        assert!(
            std::env::var_os("CHAVEIRO_TEST_USER_NAMESPACES").is_none(),
            "(CHAVEIRO_TEST_USER_NAMESPACES set): expected `unshare -Ur` to find ssh-keygen in a \
             new user namespace | received: {output:?}"
        );
        eprintln!("skipped: `unshare -Ur` cannot run ssh-keygen in a user namespace: {output:?}");
        false
    }

    /// A real client in a user namespace of its own, which is what a rootless container's
    /// process is: the same uid as the agent's, another namespace. It is a `container`
    /// request, which a key allows only when its `origins` name it.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_client_in_another_user_namespace_is_a_container_request() {
        const LOCAL_ONLY: &str = "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\n";
        const CONTAINER: &str =
            "[keys.work]\npath = \"~/id_ed25519\"\ngate = \"confirm\"\norigins = [\"container\"]\n";
        if !ssh_keygen_runs_in_a_user_namespace() {
            return;
        }

        // A key that allows `local` only refuses it, without a dialog.
        let sandbox = Sandbox::new("container-refused", LOCAL_ONLY);
        let approver = RecordingApprover::default();
        let _daemon =
            Daemon::start_with(&sandbox.options, Some(Box::new(approver.clone()))).unwrap();
        let run = keygen_sign(&sandbox, &["unshare", "-Ur"]);
        assert!(
            !run.signed,
            "(signature): expected a refusal for a client in another user namespace | \
             received: signed; stderr {:?}",
            run.stderr
        );
        assert!(approver.shown().is_empty(), "(dialog): expected none | received a dialog");
        let record = last_audit_record(&sandbox);
        assert!(record.contains(r#""reason":"origin-not-allowed""#), "received: {record}");
        assert!(record.contains(r#""origin":"container:user:["#), "received: {record}");

        // The same client signs once the key names the origin, and the dialog says where from.
        let sandbox = Sandbox::new("container-allowed", CONTAINER);
        let approver = RecordingApprover::default();
        let _daemon =
            Daemon::start_with(&sandbox.options, Some(Box::new(approver.clone()))).unwrap();
        let run = keygen_sign(&sandbox, &["unshare", "-Ur"]);
        assert!(
            run.signed,
            "(signature): expected one | received: refused; stderr {:?}",
            run.stderr
        );
        let shown = approver.shown();
        assert_eq!(shown.len(), 1, "received: {shown:?}");
        let proto::Origin::Container { namespace: Some(namespace), .. } = &shown[0].origin else {
            panic!("(origin): expected a container with its namespace | received: {:?}", shown[0]);
        };
        assert!(namespace.starts_with("user:["), "(namespace): received: {namespace}");
        assert!(last_audit_record(&sandbox).contains(r#""outcome":"allowed""#));

        // A client on the host is not a container request: this key does not answer it.
        let run = keygen_sign(&sandbox, &[]);
        assert!(
            !run.signed,
            "(signature): expected a refusal of a host client by a key that allows only \
             container | received: signed"
        );
        assert!(last_audit_record(&sandbox).contains(r#""reason":"origin-not-allowed""#));
    }

    #[test]
    fn a_hello_of_another_version_closes_the_connection() {
        let sandbox = Sandbox::new("wsl-version", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (_daemon, endpoint) = daemon_with_wsl_endpoint(&sandbox, &approver);

        let mut stream = Stream::connect(&endpoint).unwrap();
        write_frame(&mut stream, br#"{"version":2}"#);
        let mut rest = Vec::new();
        // The daemon closes its end; a request written now would get no answer.
        assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0, "received: {rest:?}");
        assert!(approver.shown().is_empty());
    }

    /// The agent these tests play: a listener is judged against this version.
    const AGENT_VERSION: &str = "0.4.2";

    fn hello_of_listener(distribution: &str, version: Option<&str>) -> Vec<u8> {
        Hello {
            version: HELLO_VERSION,
            distribution: Some(distribution.to_owned()),
            listener_version: version.map(str::to_owned),
            ..Hello::default()
        }
        .encode()
        .unwrap()
    }

    /// Opens a connection with `hello` and asks for the keys, as a relay does with the hello
    /// and the first request of a client.
    fn first_reply_after(endpoint: &Endpoint, hello: &[u8]) -> (Stream, Vec<u8>) {
        let mut stream = Stream::connect(endpoint).unwrap();
        write_frame(&mut stream, hello);
        write_frame(&mut stream, &[11]);
        let reply = read_reply(&mut stream);
        (stream, reply)
    }

    #[test]
    fn a_listener_one_release_older_or_newer_is_served() {
        let sandbox = Sandbox::new("wsl-one-apart", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (daemon, endpoint) = daemon_of_version(&sandbox, &approver, Some(AGENT_VERSION));
        for (distribution, version) in [("Older", "0.3.0"), ("Newer", "0.5.9"), ("Patch", "0.4.0")]
        {
            let (_stream, reply) =
                first_reply_after(&endpoint, &hello_of_listener(distribution, Some(version)));
            assert_eq!(
                reply[0], 12,
                "(listener {version} against agent {AGENT_VERSION}): expected IDENTITIES_ANSWER 12 | received: {reply:?}"
            );
        }
        let states: Vec<_> = daemon
            .state()
            .wsl_listeners
            .snapshot()
            .into_iter()
            .map(|listener| listener.compatibility)
            .collect();
        assert_eq!(states, [WslCompatibility::Compatible; 3]);
    }

    #[test]
    fn a_listener_of_the_same_version_or_of_none_is_served() {
        let sandbox = Sandbox::new("wsl-same-or-none", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (daemon, endpoint) = daemon_of_version(&sandbox, &approver, Some(AGENT_VERSION));
        for hello in [
            hello_of_listener("Same", Some(AGENT_VERSION)),
            // A listener from before the field, as it wrote its hello.
            br#"{"version":1,"distribution":"Before"}"#.to_vec(),
        ] {
            let (_stream, reply) = first_reply_after(&endpoint, &hello);
            assert_eq!(
                reply[0], 12,
                "(hello): expected IDENTITIES_ANSWER 12 | received: {reply:?}"
            );
        }
        let seen: Vec<_> = daemon
            .state()
            .wsl_listeners
            .snapshot()
            .into_iter()
            .map(|listener| (listener.distribution.unwrap(), listener.compatibility))
            .collect();
        assert_eq!(
            seen,
            [
                ("Before".to_owned(), WslCompatibility::Unknown),
                ("Same".to_owned(), WslCompatibility::Same),
            ]
        );
    }

    #[test]
    fn a_listener_two_releases_apart_is_refused_with_a_message_naming_both_versions() {
        let sandbox = Sandbox::new("wsl-two-apart", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (daemon, endpoint) = daemon_of_version(&sandbox, &approver, Some(AGENT_VERSION));
        for version in ["0.2.0", "0.6.0"] {
            let (mut stream, reply) =
                first_reply_after(&endpoint, &hello_of_listener("Ubuntu", Some(version)));
            let message = Refusal::message_of(&reply).unwrap_or_else(|| {
                panic!(
                    "(listener {version} against agent {AGENT_VERSION}): expected a refusal frame | received: {reply:?}"
                )
            });
            assert!(
                message.contains(AGENT_VERSION) && message.contains(version),
                "(refusal): expected both versions | received: {message}"
            );
            // The connection ends after the refusal: nothing is served behind it.
            let mut rest = Vec::new();
            assert_eq!(stream.read_to_end(&mut rest).unwrap(), 0, "received: {rest:?}");
        }
        assert!(approver.shown().is_empty());
        assert_eq!(
            daemon.state().wsl_listeners.snapshot()[0].compatibility,
            WslCompatibility::Refused
        );
    }

    /// A WSL pipe of its own, served as the daemon serves its one, that counts the
    /// connections whose `serve_connection` has not returned. `serve` counts no more than
    /// the limit, and says nothing of how many are open.
    struct CountedWslPipe {
        endpoint: Endpoint,
        open: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl CountedWslPipe {
        fn start(daemon: &Daemon, sandbox: &Sandbox) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};

            let endpoint = if cfg!(windows) {
                Endpoint::NamedPipe(format!("chaveiro-agent-counted-{}", std::process::id()))
            } else {
                let Endpoint::UnixSocket(agent) = &sandbox.options.paths.agent else {
                    panic!("(agent endpoint): expected a Unix socket off Windows");
                };
                Endpoint::UnixSocket(agent.with_file_name("counted.sock"))
            };
            let listener = Listener::bind(&endpoint).unwrap();
            let open = Arc::new(AtomicUsize::new(0));
            let counting = Arc::clone(&open);
            let agent = Arc::clone(daemon.agent());
            let wsl_listeners = Arc::clone(&daemon.state().wsl_listeners);
            thread::spawn(move || {
                while let Ok(stream) = listener.accept() {
                    let (agent, wsl_listeners) = (Arc::clone(&agent), Arc::clone(&wsl_listeners));
                    // Counted before the thread starts, so a test that sees the connection
                    // accepted cannot read zero.
                    counting.fetch_add(1, Ordering::SeqCst);
                    let counting = Arc::clone(&counting);
                    thread::spawn(move || {
                        serve_connection(stream, Transport::Wsl, &agent, &wsl_listeners, &|| false);
                        counting.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });
            Self { endpoint, open }
        }

        fn open(&self) -> usize {
            self.open.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[test]
    fn a_relay_that_sends_no_request_after_a_refused_hello_is_let_go_when_it_hangs_up() {
        let sandbox = Sandbox::new("wsl-refused-silent", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (daemon, _endpoint) = daemon_of_version(&sandbox, &approver, Some(AGENT_VERSION));
        let pipe = CountedWslPipe::start(&daemon, &sandbox);

        let mut stream = Stream::connect(&pipe.endpoint).unwrap();
        write_frame(&mut stream, &hello_of_listener("Ubuntu", Some("0.9.0")));
        // The refused connection waits for the request that never comes.
        wait_until("the refused connection to be served", || pipe.open() == 1);
        thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(pipe.open(), 1, "(refused, silent relay): expected it to wait for a request");

        drop(stream);
        wait_until("the refused connection's thread to end after the hang-up", || pipe.open() == 0);
        assert!(approver.shown().is_empty());
    }

    #[test]
    fn a_refused_connection_that_got_its_reason_ends_its_thread() {
        let sandbox = Sandbox::new("wsl-refused-ends", WSL_KEY_CONFIG);
        let approver = RecordingApprover::default();
        let (daemon, _endpoint) = daemon_of_version(&sandbox, &approver, Some(AGENT_VERSION));
        let pipe = CountedWslPipe::start(&daemon, &sandbox);

        // The client stays connected: the agent ends the connection after the reason.
        let (_stream, reply) =
            first_reply_after(&pipe.endpoint, &hello_of_listener("Ubuntu", Some("0.9.0")));
        assert!(Refusal::message_of(&reply).is_some(), "received: {reply:?}");
        wait_until("the refused connection's thread to end", || pipe.open() == 0);
    }
}
