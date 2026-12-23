// SPDX-License-Identifier: GPL-3.0-or-later

//! OpenSSH's own `ssh` logs in to a real `sshd` through the daemon, once for every key
//! algorithm the agent serves (a FIDO security key through a fake authenticator, since no
//! machine here has a device), and is turned away when the policy or the user says no.
//!
//! Each login test starts the daemon with one key fixture and an `sshd` of its own,
//! unprivileged, on a free loopback port, that accepts that one signature algorithm.
//! Running as a normal user, `sshd` lets only that same user in, so the tests log in as
//! the current user.
//!
//! The logins run only when `CHAVEIRO_TEST_SSHD` is set (see `sshd/README.md` beside this
//! file) and print a note otherwise; with it set, a missing `ssh`, `sshd` or `ssh-keygen`
//! fails the test. The helpers' own tests below run either way.
//!
//! Unix only. Win32-OpenSSH's `sshd` has a same-user path when it is not SYSTEM, but
//! Windows has no `sshd` unless an administrator installs it; the README says more.

#![cfg(unix)]
// The helpers are test code outside `#[test]` functions, where the workspace's in-test
// allowances do not reach.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test setup: a failure should stop the test with its message"
)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use chaveiro_agent::daemon::{Daemon, Options, Replacements};
use chaveiro_core::audit::{AuditAction, AuditEvent, AuditOutcome, AuditRecord};
use chaveiro_core::engine::Prompter;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::{Endpoint, Paths};
#[cfg(target_os = "linux")]
use chaveiro_platform::tpm::swtpm::Swtpm;
#[cfg(target_os = "linux")]
use chaveiro_platform::tpm::{SystemTpm, TpmKeyStore};
use chaveiro_prompt_proto as prompt;
use chaveiro_proto::{Client, Request, Response};
use chaveiro_ssh::agent::{Approver, AskOutcome};
use chaveiro_ssh::certificate::RECHECK_INTERVAL;
use chaveiro_ssh::key::PublicKeyInfo;
use chaveiro_ssh::security_key::testing::ScriptedAuthenticator;
use chaveiro_ssh::security_key::{Authenticator, FLAG_USER_PRESENCE_REQUIRED, SecurityKeyFile};
#[cfg(target_os = "linux")]
use chaveiro_ssh::tpm::{create_tpm_key, tpm_key_name};

/// The variable that turns the logins on.
const GATE_VARIABLE: &str = "CHAVEIRO_TEST_SSHD";

/// The passphrase of every encrypted key fixture.
const PASSPHRASE: &str = "correct horse battery staple";

/// Where `sshd` lives when it is not on a normal user's `PATH`: Debian and Ubuntu put it
/// in `/usr/sbin`, Homebrew in its own `sbin`.
const SBIN_DIRECTORIES: [&str; 4] = ["/usr/sbin", "/usr/local/sbin", "/sbin", "/opt/homebrew/sbin"];

/// The longest a login, a key generation or a lookup may take before it is killed.
const COMMAND_DEADLINE: Duration = Duration::from_secs(60);

// --- The OpenSSH programs ---------------------------------------------------------------

/// Absolute paths of the OpenSSH programs the tests run.
struct OpenSsh {
    ssh: PathBuf,
    /// Absolute: `sshd` refuses to start otherwise, since it re-executes itself.
    sshd: PathBuf,
    keygen: PathBuf,
}

impl OpenSsh {
    /// The programs, when [`GATE_VARIABLE`] asks for the logins. `None` with a note when it
    /// does not; a panic naming the program when it does and one is missing.
    fn requested() -> Option<Self> {
        if !logins_requested(std::env::var_os(GATE_VARIABLE).as_deref()) {
            eprintln!(
                "skipped: set {GATE_VARIABLE}=1 to log in to a local sshd (see crates/chaveiro-agent/tests/sshd/README.md)"
            );
            return None;
        }
        let directories = search_directories(std::env::var_os("PATH").as_deref());
        let find = |name: &str| {
            find_program(name, &directories).unwrap_or_else(|| {
                panic!(
                    "({GATE_VARIABLE} is set): expected the program `{name}` in one of {directories:?} | received: not found. Install openssh-client and openssh-server, or unset {GATE_VARIABLE}"
                )
            })
        };
        Some(Self { ssh: find("ssh"), sshd: find("sshd"), keygen: find("ssh-keygen") })
    }
}

/// Whether the value of [`GATE_VARIABLE`] asks for the logins: set, not empty, not `0`.
fn logins_requested(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| !value.is_empty() && value != "0")
}

/// The absolute directories of `path` (the `PATH` variable), then [`SBIN_DIRECTORIES`].
fn search_directories(path: Option<&OsStr>) -> Vec<PathBuf> {
    let mut directories: Vec<PathBuf> = path
        .map(|path| std::env::split_paths(path).filter(|entry| entry.is_absolute()).collect())
        .unwrap_or_default();
    directories.extend(SBIN_DIRECTORIES.iter().map(PathBuf::from));
    directories
}

/// The first file called `name` in `directories` that someone may execute.
fn find_program(name: &str, directories: &[PathBuf]) -> Option<PathBuf> {
    directories.iter().map(|directory| directory.join(name)).find(|candidate| {
        fs::metadata(candidate)
            .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
}

// --- Running programs ---------------------------------------------------------------------

/// How a program run by [`run_with_deadline`] ended.
struct Finished {
    /// `None` when it ran past the deadline and was killed.
    status: Option<ExitStatus>,
    stdout: String,
    stderr: String,
}

impl Finished {
    fn succeeded(&self) -> bool {
        self.status.is_some_and(|status| status.success())
    }
}

/// Runs `command` with no input, its output in files `<label>.out` and `<label>.err` of
/// `directory`, and kills it after `deadline`. Files rather than pipes: nothing has to
/// drain them while the program runs, and they stay behind to read.
fn run_with_deadline(
    command: &mut Command,
    directory: &Path,
    label: &str,
    deadline: Duration,
) -> Finished {
    let stdout_path = directory.join(format!("{label}.out"));
    let stderr_path = directory.join(format!("{label}.err"));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(fs::File::create(&stdout_path).unwrap())
        .stderr(fs::File::create(&stderr_path).unwrap())
        .spawn()
        .unwrap_or_else(|error| panic!("({label}): expected it to start | received: {error}"));
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if started.elapsed() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let read = |path: &Path| fs::read_to_string(path).unwrap_or_default();
    Finished { status, stdout: read(&stdout_path), stderr: read(&stderr_path) }
}

/// The name of the user running the tests, the only one an unprivileged `sshd` lets in.
fn current_user(directory: &Path) -> String {
    let finished =
        run_with_deadline(Command::new("id").arg("-un"), directory, "id", COMMAND_DEADLINE);
    let user = finished.stdout.trim().to_owned();
    assert!(
        finished.succeeded() && !user.is_empty(),
        "(id -un): expected the current user name | received: {:?}, stdout {:?}, stderr {:?}",
        finished.status,
        finished.stdout,
        finished.stderr
    );
    user
}

// --- sshd ---------------------------------------------------------------------------------

/// What an `sshd` of the tests serves.
struct SshdSettings<'a> {
    host_key: &'a Path,
    authorized_keys: &'a Path,
    /// The only user let in.
    user: &'a str,
    /// The only signature algorithm accepted for a public key login. A comma-separated
    /// list when a certificate's own algorithm is accepted too.
    algorithm: &'a str,
    /// The public key of a certificate authority whose user certificates let their holder
    /// in, as `TrustedUserCAKeys`.
    trusted_user_ca: Option<&'a Path>,
}

/// The configuration of an unprivileged `sshd` on `127.0.0.1:port`: public key logins
/// only, with the one algorithm of `settings`, from an `authorized_keys` outside any home.
fn sshd_config(port: u16, settings: &SshdSettings<'_>) -> String {
    let trusted_user_ca = settings
        .trusted_user_ca
        .map(|authority| format!("TrustedUserCAKeys {}\n", authority.display()))
        .unwrap_or_default();
    format!(
        "ListenAddress 127.0.0.1:{port}\n\
         HostKey {host_key}\n\
         # Not root: no PID file in /run, no PAM, no ownership checks on the temp dir.\n\
         PidFile none\n\
         UsePAM no\n\
         StrictModes no\n\
         AuthorizedKeysFile {authorized_keys}\n\
         AllowUsers {user}\n\
         AuthenticationMethods publickey\n\
         PubkeyAuthentication yes\n\
         PubkeyAcceptedAlgorithms {algorithm}\n\
         {trusted_user_ca}\
         PasswordAuthentication no\n\
         KbdInteractiveAuthentication no\n\
         UseDNS no\n\
         # VERBOSE names the key of each accepted login.\n\
         LogLevel VERBOSE\n",
        host_key = settings.host_key.display(),
        authorized_keys = settings.authorized_keys.display(),
        user = settings.user,
        algorithm = settings.algorithm,
    )
}

/// An `sshd -D -e` running in the background, killed on drop.
struct Sshd {
    child: Child,
    port: u16,
    log: PathBuf,
}

impl Sshd {
    /// Generates a host key in `directory` and starts `sshd` there, letting `user` in
    /// with `authorized_key` signing as `algorithm`.
    fn start(
        openssh: &OpenSsh,
        directory: &Path,
        user: &str,
        algorithm: &str,
        authorized_key: &str,
    ) -> Self {
        Self::start_trusting(openssh, directory, user, algorithm, authorized_key, None)
    }

    /// As [`Sshd::start`], and also letting in the holder of a user certificate signed by
    /// the authority whose public key is `trusted_user_ca`.
    fn start_trusting(
        openssh: &OpenSsh,
        directory: &Path,
        user: &str,
        algorithm: &str,
        authorized_key: &str,
        trusted_user_ca: Option<&Path>,
    ) -> Self {
        let host_key = directory.join("ssh_host_ed25519_key");
        let generated = run_with_deadline(
            Command::new(&openssh.keygen)
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "chaveiro-test-host", "-f"])
                .arg(&host_key),
            directory,
            "ssh-keygen",
            COMMAND_DEADLINE,
        );
        assert!(
            generated.succeeded(),
            "(ssh-keygen): expected a host key at {} | received: {:?}, {}",
            host_key.display(),
            generated.status,
            generated.stderr
        );
        let authorized_keys = directory.join("authorized_keys");
        fs::write(&authorized_keys, format!("{}\n", authorized_key.trim())).unwrap();
        let settings = SshdSettings {
            host_key: &host_key,
            authorized_keys: &authorized_keys,
            user,
            algorithm,
            trusted_user_ca,
        };

        // The port is free when picked and may be taken before sshd binds it: then sshd
        // exits, and another port is tried.
        let mut failures = Vec::new();
        for attempt in 0..5 {
            let port = free_port();
            let config = directory.join(format!("sshd_config.{attempt}"));
            fs::write(&config, sshd_config(port, &settings)).unwrap();
            let log = directory.join(format!("sshd.{attempt}.log"));
            let child = Command::new(&openssh.sshd)
                .arg("-D")
                .arg("-e")
                .arg("-f")
                .arg(&config)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(fs::File::create(&log).unwrap())
                .spawn()
                .unwrap_or_else(|error| {
                    panic!("({}): expected it to start | received: {error}", openssh.sshd.display())
                });
            let mut sshd = Self { child, port, log };
            match sshd.wait_until_ready() {
                Ok(()) => return sshd,
                Err(problem) => failures.push(format!("port {port}: {problem}\n{}", sshd.log())),
            }
        }
        panic!("(sshd): expected it to listen on a free port | received:\n{}", failures.join("\n"))
    }

    /// Waits until `sshd` logs that it listens on its port. Fails when it exits first, or
    /// says nothing for 10 s.
    ///
    /// The log rather than a probe connection: from 9.8 on, `sshd` penalises an address
    /// that connects without trying to log in, and could turn the real login away.
    fn wait_until_ready(&mut self) -> Result<(), String> {
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(10) {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Err(format!("exited with {status}"));
            }
            if reports_listening(&self.log(), self.port) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(20));
        }
        Err("no `Server listening` line within 10 s".to_owned())
    }

    /// What `sshd` wrote to its stderr so far.
    fn log(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Whether the `sshd` log `log` says it listens on `127.0.0.1:port`. It writes that line
/// right after `listen()`, so connections are accepted from then on.
fn reports_listening(log: &str, port: u16) -> bool {
    let line = format!("Server listening on 127.0.0.1 port {port}.");
    log.lines().any(|written| written.trim() == line)
}

/// A loopback port nothing listened on a moment ago.
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

// --- The daemon ---------------------------------------------------------------------------

/// A user who approves every dialog and types the fixtures' passphrase when asked for it.
struct ApprovesWithThePassphrase;

impl Approver for ApprovesWithThePassphrase {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let response = prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Approve,
            secret: request.ask.needs_secret().then(|| prompt::Secret::new(PASSPHRASE.to_owned())),
            retention: None,
            burst: false,
            sign_session: false,
            quick_unlock: None,
        };
        match respond(response) {
            prompt::Verdict::Accepted => AskOutcome::Answered,
            prompt::Verdict::Cancelled => AskOutcome::Cancelled,
            prompt::Verdict::Rejected { .. } => {
                AskOutcome::Failed("the fixture passphrase was rejected".to_owned())
            }
        }
    }
}

/// A user who refuses every dialog, and counts them.
struct DeniesEveryDialog {
    asked: Arc<AtomicUsize>,
}

impl Approver for DeniesEveryDialog {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let response = prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Deny,
            secret: None,
            retention: None,
            burst: false,
            sign_session: false,
            quick_unlock: None,
        };
        match respond(response) {
            prompt::Verdict::Accepted => AskOutcome::Answered,
            prompt::Verdict::Cancelled | prompt::Verdict::Rejected { .. } => AskOutcome::Cancelled,
        }
    }
}

/// A daemon's directories under the system temp dir, with one key as the key `name`,
/// removed on drop.
struct AgentSandbox {
    directory: PathBuf,
    options: Options,
    name: String,
    public_key: String,
    public_key_file: PathBuf,
    fingerprint: String,
}

/// A key installed in a sandbox's home: what [`AgentSandbox::assemble`] needs of it.
struct InstalledKey {
    /// The private key file's name in the home directory; empty for an entry that has no
    /// file (a TPM key).
    file_name: String,
    /// The public key as an `authorized_keys` line.
    public_key: String,
    public_key_file: PathBuf,
    fingerprint: String,
}

impl AgentSandbox {
    /// Serves the fixture `fixture` (encrypted with [`PASSPHRASE`]) as the key `name` with
    /// `policy`, lines of a `[keys.<name>]` table.
    fn new(label: &str, name: &str, fixture: &str, policy: &str) -> Self {
        Self::assemble(label, name, "", policy, |home| {
            // Copies, readable by their owner only: the agent refuses a key file others can
            // read, and a checkout under WSL's /mnt/c shows every file as 0777.
            let fixtures =
                Path::new(env!("CARGO_MANIFEST_DIR")).join("../chaveiro-ssh/tests/fixtures");
            let private_key = home.join(fixture);
            fs::copy(fixtures.join(fixture), &private_key).unwrap();
            fs::set_permissions(&private_key, fs::Permissions::from_mode(0o600)).unwrap();
            let public_key_file = home.join(format!("{fixture}.pub"));
            fs::copy(fixtures.join(format!("{fixture}.pub")), &public_key_file).unwrap();
            fs::set_permissions(&public_key_file, fs::Permissions::from_mode(0o644)).unwrap();
            let public_key = fs::read_to_string(&public_key_file).unwrap().trim().to_owned();
            let fingerprint = PublicKeyInfo::from_openssh_line(&public_key).unwrap().fingerprint;
            InstalledKey { file_name: fixture.to_owned(), public_key, public_key_file, fingerprint }
        })
    }

    /// Serves the key `device` holds as the security key `name` with `policy`, lines of a
    /// `[keys.<name>]` table. The `id_*_sk` file is the one `ssh-keygen -t <type>-sk` writes
    /// (a handle and a public key, nothing secret), made for `ssh:` and a touch.
    fn with_security_key(
        label: &str,
        name: &str,
        device: &ScriptedAuthenticator,
        policy: &str,
    ) -> Self {
        Self::assemble(label, name, "source = \"security-key\"\n", policy, |home| {
            let file_name = "id_fido_sk";
            let text = device.key_file_text(FLAG_USER_PRESENCE_REQUIRED);
            let private_key = home.join(file_name);
            fs::write(&private_key, &text).unwrap();
            fs::set_permissions(&private_key, fs::Permissions::from_mode(0o600)).unwrap();
            let listed = SecurityKeyFile::parse(text.as_bytes()).unwrap();
            let public_key = listed.public.authorized_keys_line("chaveiro-test-sk").unwrap();
            let public_key_file = home.join(format!("{file_name}.pub"));
            fs::write(&public_key_file, format!("{public_key}\n")).unwrap();
            fs::set_permissions(&public_key_file, fs::Permissions::from_mode(0o644)).unwrap();
            InstalledKey {
                file_name: file_name.to_owned(),
                public_key,
                public_key_file,
                fingerprint: listed.public.fingerprint,
            }
        })
    }

    /// Serves the TPM key `key_name`, whose public half is `public_key` (an `authorized_keys`
    /// line), as the key `name` with `policy`. The key itself lives in the TPM the test gives
    /// the daemon.
    #[cfg(target_os = "linux")]
    fn with_tpm_key(
        label: &str,
        name: &str,
        key_name: &str,
        public_key: &str,
        policy: &str,
    ) -> Self {
        let source_line =
            format!("source = \"tpm\"\nkey_name = \"{key_name}\"\npublic_key = \"{public_key}\"\n");
        Self::assemble(label, name, &source_line, policy, |home| {
            let public_key_file = home.join("id_tpm.pub");
            fs::write(&public_key_file, format!("{public_key}\n")).unwrap();
            fs::set_permissions(&public_key_file, fs::Permissions::from_mode(0o644)).unwrap();
            InstalledKey {
                file_name: String::new(),
                public_key: public_key.to_owned(),
                public_key_file,
                fingerprint: PublicKeyInfo::from_openssh_line(public_key).unwrap().fingerprint,
            }
        })
    }

    /// The sandbox's directories and configuration around the key `install` puts in the
    /// home directory. `source_line` and `policy` are lines of the `[keys.<name>]` table.
    fn assemble(
        label: &str,
        name: &str,
        source_line: &str,
        policy: &str,
        install: impl FnOnce(&Path) -> InstalledKey,
    ) -> Self {
        let unique = format!("chaveiro-sshd-{label}-{}", std::process::id());
        let directory = Paths::sandbox_base_directory().join(&unique);
        let _ = fs::remove_dir_all(&directory);
        let home = directory.join("home");
        fs::create_dir_all(&home).unwrap();
        let key = install(&home);

        // A test namespace of its own, so the daemon never meets a real install's entries.
        let paths = Paths::sandboxed(&directory, &unique).unwrap();
        let config_file = paths.config_file();
        fs::create_dir_all(config_file.parent().unwrap()).unwrap();
        fs::write(
            &config_file,
            format!(
                "[keys.\"{name}\"]\n{source_line}{path_line}{policy}",
                path_line = if key.file_name.is_empty() {
                    String::new()
                } else {
                    format!("path = \"~/{}\"\n", key.file_name)
                }
            ),
        )
        .unwrap();
        Self {
            directory,
            options: Options { paths, config_file, home },
            name: name.to_owned(),
            public_key: key.public_key,
            public_key_file: key.public_key_file,
            fingerprint: key.fingerprint,
        }
    }

    fn start(&self, approver: impl Approver + 'static) -> Daemon {
        Daemon::start_with(&self.options, Some(Box::new(approver)))
            .unwrap_or_else(|error| panic!("(daemon): expected it to start | received: {error}"))
    }

    /// Starts the daemon with `authenticator` as the device its security keys sign with,
    /// instead of the FIDO devices of this machine.
    fn start_with_authenticator(
        &self,
        approver: impl Approver + 'static,
        authenticator: Arc<dyn Authenticator>,
    ) -> Daemon {
        let replacements = Replacements {
            approver: Some(Box::new(approver)),
            authenticator: Some(authenticator),
            ..Replacements::default()
        };
        Daemon::start_replacing(&self.options, replacements)
            .unwrap_or_else(|error| panic!("(daemon): expected it to start | received: {error}"))
    }

    /// Starts the daemon with `tpm` as the TPM its TPM keys are made in and sign with,
    /// instead of this machine's.
    #[cfg(target_os = "linux")]
    fn start_with_tpm(
        &self,
        approver: impl Approver + 'static,
        tpm: Arc<dyn TpmKeyStore>,
    ) -> Daemon {
        let replacements = Replacements {
            approver: Some(Box::new(approver)),
            tpm: Some(tpm),
            ..Replacements::default()
        };
        Daemon::start_replacing(&self.options, replacements)
            .unwrap_or_else(|error| panic!("(daemon): expected it to start | received: {error}"))
    }

    /// The daemon's home directory, where the key files and their certificates are.
    fn home(&self) -> &Path {
        &self.options.home
    }

    fn agent_socket(&self) -> &Path {
        match &self.options.paths.agent {
            Endpoint::UnixSocket(path) => path,
            other => panic!("(agent endpoint): expected a Unix socket | received: {other:?}"),
        }
    }

    fn fingerprint(&self) -> String {
        self.fingerprint.clone()
    }

    /// The newest audit records, read over the control channel as `chaveiro log` does.
    fn audit_tail(&self) -> Vec<AuditRecord> {
        let mut control = Client::new(Stream::connect(&self.options.paths.control).unwrap());
        match control.call(&Request::AuditTail { limit: 100 }) {
            Ok(Response::AuditTail { records }) => records,
            other => panic!("(audit-tail): expected the records | received: {other:?}"),
        }
    }

    /// The signature record of this sandbox's key, waiting for it up to 3 s.
    fn signature_record(&self) -> AuditEvent {
        let started = Instant::now();
        loop {
            let records = self.audit_tail();
            if let Some(event) = last_signature_with(&records, &self.name) {
                return event.clone();
            }
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "(audit): expected a sign record for key {:?} | received: {records:?}",
                self.name
            );
            thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for AgentSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

/// The newest record of a signature with the key `name` in `records`.
fn last_signature_with<'a>(records: &'a [AuditRecord], name: &str) -> Option<&'a AuditEvent> {
    records
        .iter()
        .rev()
        .map(|record| &record.event)
        .find(|event| event.action == AuditAction::Sign && event.subject.as_deref() == Some(name))
}

// --- ssh ----------------------------------------------------------------------------------

/// What `ssh` is told to offer.
enum Offer<'a> {
    /// The key whose public half is in a file, and nothing else the agent holds.
    PublicKeyFile,
    /// Whatever the agent lists, as a user with no `IdentityFile` and no `IdentitiesOnly`
    /// gets. Only a file that does not exist is named as the identity, so that `ssh` does
    /// not read the default keys of the real user.
    EverythingTheAgentLists,
    /// Only the identity whose file is the certificate, as a `Host` block with
    /// `IdentityFile` and `IdentitiesOnly yes` names it.
    CertificateFileOnly(&'a Path),
}

/// Runs `ssh -v` as `user` to the `sshd` on `port`, with only the key of `sandbox` from
/// its agent and only `algorithm`, and has the server run `echo ok-<algorithm>`.
fn log_in(
    openssh: &OpenSsh,
    sandbox: &AgentSandbox,
    user: &str,
    port: u16,
    algorithm: &str,
) -> Finished {
    log_in_offering(openssh, sandbox, user, port, algorithm, &Offer::PublicKeyFile)
}

/// As [`log_in`], offering what `offer` says.
fn log_in_offering(
    openssh: &OpenSsh,
    sandbox: &AgentSandbox,
    user: &str,
    port: u16,
    algorithm: &str,
    offer: &Offer<'_>,
) -> Finished {
    // `-o Name=value`, with a value that may be a path.
    let option = |name: &str, value: &OsStr| {
        let mut text = OsString::from(format!("{name}="));
        text.push(value);
        text
    };
    let mut command = Command::new(&openssh.ssh);
    command
        .args(["-F", "none", "-v"])
        .arg("-o")
        .arg(option("IdentityAgent", sandbox.agent_socket().as_os_str()));
    match offer {
        Offer::PublicKeyFile => {
            command.args(["-o", "IdentitiesOnly=yes", "-i"]).arg(&sandbox.public_key_file);
        }
        Offer::EverythingTheAgentLists => {
            command.arg("-o").arg(option(
                "IdentityFile",
                sandbox.directory.join("no-such-identity").as_os_str(),
            ));
        }
        Offer::CertificateFileOnly(certificate) => {
            command.args(["-o", "IdentitiesOnly=yes", "-i"]).arg(certificate);
        }
    }
    command
        .args([
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            // Never a passphrase or password prompt: a refused key must fail the login.
            "-o",
            "BatchMode=yes",
            "-o",
            "PreferredAuthentications=publickey",
            "-o",
            "ConnectTimeout=10",
        ])
        .arg("-o")
        .arg(option("PubkeyAcceptedAlgorithms", OsStr::new(algorithm)))
        .arg("-p")
        .arg(port.to_string())
        .arg(format!("{user}@127.0.0.1"))
        .arg(format!("echo ok-{algorithm}"))
        // IdentityAgent wins over it anyway; removed so no other agent is ever in play.
        .env_remove("SSH_AUTH_SOCK");
    run_with_deadline(
        &mut command,
        &sandbox.directory,
        &format!("ssh-{algorithm}"),
        COMMAND_DEADLINE,
    )
}

/// The failure message of a login, with what tells why: ssh's `-v` output and sshd's log.
fn login_report(what: &str, login: &Finished, sshd: &Sshd) -> String {
    format!(
        "({what})\n--- ssh status: {:?}\n--- ssh stdout:\n{}\n--- ssh -v stderr:\n{}\n--- sshd log:\n{}",
        login.status,
        login.stdout,
        login.stderr,
        sshd.log()
    )
}

// --- The logins ---------------------------------------------------------------------------

/// Logs in with the fixture `fixture` offered as `algorithm`, and checks the output, the
/// agent's audit record and sshd's record of the accepted key.
fn logs_in_through_the_agent(algorithm: &str, fixture: &str) {
    let Some(openssh) = OpenSsh::requested() else { return };
    let sandbox = AgentSandbox::new(algorithm, fixture, fixture, "gate = \"none\"\n");
    let _daemon = sandbox.start(ApprovesWithThePassphrase);
    let user = current_user(&sandbox.directory);
    let sshd = Sshd::start(&openssh, &sandbox.directory, &user, algorithm, &sandbox.public_key);

    let login = log_in(&openssh, &sandbox, &user, sshd.port, algorithm);

    assert_logged_in_with_the_key(&sandbox, &sshd, &user, algorithm, &login, "passphrase");
}

/// Checks a login of `algorithm` that `login` made with the key of `sandbox`: the output,
/// the agent's audit record, which says the key was approved by `approval`, and sshd's
/// record of the accepted key.
fn assert_logged_in_with_the_key(
    sandbox: &AgentSandbox,
    sshd: &Sshd,
    user: &str,
    algorithm: &str,
    login: &Finished,
    approval: &str,
) {
    let expected = format!("ok-{algorithm}");
    assert!(
        login.succeeded() && login.stdout.trim() == expected,
        "{}",
        login_report(
            &format!("login with {algorithm}: expected exit 0 and {expected:?}"),
            login,
            sshd
        )
    );

    let fingerprint = sandbox.fingerprint();
    let signed = sandbox.signature_record();
    let purpose = format!("login {user}");
    assert_eq!(
        (
            signed.outcome,
            signed.subject_id.as_deref(),
            signed.purpose.as_deref(),
            signed.origin.as_deref(),
            signed.approval.as_deref(),
        ),
        (
            AuditOutcome::Allowed,
            Some(fingerprint.as_str()),
            Some(purpose.as_str()),
            Some("local"),
            Some(approval),
        ),
        "(audit for {algorithm}): expected an allowed login signature | received: {signed:?}"
    );
    // sshd checked the signature against the one algorithm it accepts.
    let accepted = format!("Accepted publickey for {user} from 127.0.0.1");
    let log = sshd.log();
    assert!(
        log.lines().any(|line| line.contains(&accepted) && line.contains(&fingerprint)),
        "(sshd log for {algorithm}): expected {accepted:?} with {fingerprint} | received:\n{log}"
    );
}

#[test]
fn ssh_logs_in_with_an_ed25519_key_from_the_agent() {
    logs_in_through_the_agent("ssh-ed25519", "id_ed25519");
}

#[test]
fn ssh_logs_in_with_an_rsa_key_signing_rsa_sha2_256() {
    logs_in_through_the_agent("rsa-sha2-256", "id_rsa");
}

#[test]
fn ssh_logs_in_with_an_rsa_key_signing_rsa_sha2_512() {
    logs_in_through_the_agent("rsa-sha2-512", "id_rsa");
}

#[test]
fn ssh_logs_in_with_an_ecdsa_p256_key_from_the_agent() {
    logs_in_through_the_agent("ecdsa-sha2-nistp256", "id_ecdsa_p256");
}

#[test]
fn ssh_logs_in_with_an_ecdsa_p384_key_from_the_agent() {
    logs_in_through_the_agent("ecdsa-sha2-nistp384", "id_ecdsa_p384");
}

#[test]
fn ssh_logs_in_with_an_ecdsa_p521_key_from_the_agent() {
    logs_in_through_the_agent("ecdsa-sha2-nistp521", "id_ecdsa_p521");
}

/// Logs in with the FIDO security key `device` holds, offered as `algorithm`, through a
/// daemon whose authenticator is `device` and not a USB key. `sshd` checks the signature as
/// it does for a real key: the device's signature over the application hash, the flags, the
/// counter and the hash of the session data, and a touch (the flags' user-present bit).
fn logs_in_with_a_security_key(label: &str, algorithm: &str, device: ScriptedAuthenticator) {
    let Some(openssh) = OpenSsh::requested() else { return };
    let device = Arc::new(device);
    let sandbox = AgentSandbox::with_security_key(label, "fido", &device, "gate = \"none\"\n");
    let dialogs = Arc::new(AtomicUsize::new(0));
    let _daemon = sandbox.start_with_authenticator(
        DeniesEveryDialog { asked: Arc::clone(&dialogs) },
        Arc::clone(&device) as Arc<dyn Authenticator>,
    );
    let user = current_user(&sandbox.directory);
    let sshd = Sshd::start(&openssh, &sandbox.directory, &user, algorithm, &sandbox.public_key);

    // Whatever the agent lists, not `-i <id_fido_sk.pub>`: OpenSSH 10.5 takes an sk
    // identity file for a key that lives on an authenticator, and skips it when it has no
    // provider (the agent's key is then never matched). A user with the key only in the
    // agent logs in this way.
    let login = log_in_offering(
        &openssh,
        &sandbox,
        &user,
        sshd.port,
        algorithm,
        &Offer::EverythingTheAgentLists,
    );

    assert_logged_in_with_the_key(&sandbox, &sshd, &user, algorithm, &login, "none");
    let asked_of_the_device = device.seen();
    assert_eq!(
        asked_of_the_device.len(),
        1,
        "(device requests for {algorithm}): expected the one signature of the login | received: {asked_of_the_device:?}"
    );
    assert_eq!(
        (asked_of_the_device[0].application.as_str(), asked_of_the_device[0].user_presence),
        ("ssh:", true),
        "(device request for {algorithm}): expected the application ssh: and a touch asked for"
    );
    assert_eq!(
        dialogs.load(Ordering::SeqCst),
        0,
        "(dialogs for {algorithm}): expected none, since the key's gate is none and the touch is the device's"
    );
}

#[test]
fn ssh_logs_in_with_an_ed25519_security_key_through_a_fake_authenticator() {
    logs_in_with_a_security_key(
        "sk-ed25519",
        "sk-ssh-ed25519@openssh.com",
        ScriptedAuthenticator::ed25519(),
    );
}

#[test]
fn ssh_logs_in_with_an_ecdsa_p256_security_key_through_a_fake_authenticator() {
    logs_in_with_a_security_key(
        "sk-ecdsa",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        ScriptedAuthenticator::ecdsa_p256(),
    );
}

/// Logs in with an ECDSA P-256 key that lives in a software TPM (`swtpm`): made in it, listed
/// by the agent from its configuration, and signed with by the TPM at the login, which `sshd`
/// checks as it does any `ecdsa-sha2-nistp256` signature. A key with a PIN asks for it in the
/// agent's dialog, where the user types [`PASSPHRASE`].
///
/// Returns the daemon's audit record of the signature and how many dialogs opened, or `None`
/// when the logins or the software TPM are not requested.
#[cfg(target_os = "linux")]
fn logs_in_with_a_tpm_key(label: &str, pin: Option<&str>) -> Option<(AuditEvent, usize)> {
    let algorithm = "ecdsa-sha2-nistp256";
    let openssh = OpenSsh::requested()?;
    let swtpm = Swtpm::requested()?;

    // One connection at a time reaches the software TPM: the key is made through the store
    // the daemon then signs with, and its key files stay beside the TPM's own state.
    let store = Arc::new(SystemTpm::with_transport(
        Box::new(swtpm.transport()),
        swtpm.directory().join("tpm-keys"),
    ));
    let key_name = tpm_key_name("tester", label);
    let created = create_tpm_key(store.as_ref(), &key_name, pin).unwrap();
    let public_key = created.public.authorized_keys_line("chaveiro-test-tpm").unwrap();

    let sandbox =
        AgentSandbox::with_tpm_key(label, "tpm", &key_name, &public_key, "gate = \"none\"\n");
    let asked = Arc::new(AtomicUsize::new(0));
    let _daemon = if pin.is_some() {
        sandbox.start_with_tpm(ApprovesWithThePassphrase, store as Arc<dyn TpmKeyStore>)
    } else {
        sandbox.start_with_tpm(
            DeniesEveryDialog { asked: Arc::clone(&asked) },
            store as Arc<dyn TpmKeyStore>,
        )
    };
    let user = current_user(&sandbox.directory);
    let sshd = Sshd::start(&openssh, &sandbox.directory, &user, algorithm, &sandbox.public_key);

    // Whatever the agent lists: the key is only in the agent, as it is for a user with a
    // TPM key.
    let login = log_in_offering(
        &openssh,
        &sandbox,
        &user,
        sshd.port,
        algorithm,
        &Offer::EverythingTheAgentLists,
    );
    assert_logged_in_with_the_key(&sandbox, &sshd, &user, algorithm, &login, "none");
    Some((sandbox.signature_record(), asked.load(Ordering::SeqCst)))
}

#[cfg(target_os = "linux")]
#[test]
fn ssh_logs_in_with_a_tpm_key_made_in_a_software_tpm() {
    let Some((signed, dialogs)) = logs_in_with_a_tpm_key("tpm-plain", None) else { return };
    assert_eq!(
        dialogs, 0,
        "(dialogs for a TPM key without a PIN): expected none, since the gate is none | received: {dialogs} for {signed:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn ssh_logs_in_with_a_tpm_key_that_asks_for_its_pin() {
    logs_in_with_a_tpm_key("tpm-pin", Some(PASSPHRASE));
}

/// Tries to log in with a key the agent will not sign with, and checks that the login
/// failed. Returns the audit record of the refusal and how many dialogs opened, or `None`
/// when the logins are not requested.
fn refused_login(label: &str, policy: &str) -> Option<(AuditEvent, usize)> {
    let openssh = OpenSsh::requested()?;
    let algorithm = "ssh-ed25519";
    let sandbox = AgentSandbox::new(label, "refused", "id_ed25519", policy);
    let asked = Arc::new(AtomicUsize::new(0));
    let _daemon = sandbox.start(DeniesEveryDialog { asked: Arc::clone(&asked) });
    let user = current_user(&sandbox.directory);
    let sshd = Sshd::start(&openssh, &sandbox.directory, &user, algorithm, &sandbox.public_key);

    let login = log_in(&openssh, &sandbox, &user, sshd.port, algorithm);
    assert!(
        login.status.is_some()
            && !login.succeeded()
            && login.stderr.contains("Permission denied")
            && !login.stdout.contains("ok-"),
        "{}",
        login_report(
            "refused key: expected the login to fail with Permission denied",
            &login,
            &sshd
        )
    );
    Some((sandbox.signature_record(), asked.load(Ordering::SeqCst)))
}

#[test]
fn a_key_whose_origins_leave_out_this_machine_is_refused_without_a_dialog() {
    let policy = "gate = \"none\"\norigins = [\"forwarded:elsewhere.example.com\"]\n";
    let Some((refused, dialogs)) = refused_login("origins", policy) else { return };
    assert_eq!(
        (refused.outcome, refused.reason.as_deref(), refused.origin.as_deref(), dialogs),
        (AuditOutcome::Refused, Some("origin-not-allowed"), Some("local"), 0),
        "(audit): expected a refusal by origin and no dialog | received: {refused:?}, {dialogs} dialogs"
    );
}

#[test]
fn a_denied_dialog_fails_the_login() {
    let Some((denied, dialogs)) = refused_login("denied", "gate = \"confirm\"\n") else { return };
    assert_eq!(
        (denied.outcome, denied.reason.as_deref(), dialogs),
        (AuditOutcome::Denied, Some("user-denied"), 1),
        "(audit): expected one dialog, denied | received: {denied:?}, {dialogs} dialogs"
    );
}

// --- Certificates -------------------------------------------------------------------------

/// What the certificate logins offer: the key and its certificate, both signed as ed25519.
const CERTIFICATE_ALGORITHMS: &str = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com";

/// The key id the tests' certificates carry, which sshd logs.
const CERTIFICATE_KEY_ID: &str = "chaveiro-test-certificate";

/// A throwaway certificate authority in `directory`, and the `sshd` that trusts it for the
/// user: no `authorized_keys` line lets the plain key in, so only a certificate can.
struct CertificateSetup {
    sandbox: AgentSandbox,
    user: String,
    authority: PathBuf,
    sshd: Sshd,
}

impl CertificateSetup {
    /// The ed25519 fixture served by a daemon with `gate = "none"`, and an `sshd` that
    /// trusts a new authority. No certificate exists yet.
    fn start(openssh: &OpenSsh, label: &str) -> (Self, Daemon) {
        let sandbox = AgentSandbox::new(label, "certified", "id_ed25519", "gate = \"none\"\n");
        let user = current_user(&sandbox.directory);
        let authority = sandbox.directory.join("authority");
        let generated = run_with_deadline(
            Command::new(&openssh.keygen)
                .args(["-q", "-t", "ed25519", "-N", "", "-C", "chaveiro-test-authority", "-f"])
                .arg(&authority),
            &sandbox.directory,
            "ssh-keygen-authority",
            COMMAND_DEADLINE,
        );
        assert!(
            generated.succeeded(),
            "(ssh-keygen): expected an authority key at {} | received: {:?}, {}",
            authority.display(),
            generated.status,
            generated.stderr
        );
        let authority_public = authority.with_extension("pub");
        let sshd = Sshd::start_trusting(
            openssh,
            &sandbox.directory,
            &user,
            CERTIFICATE_ALGORITHMS,
            // No line: the plain key must not be what lets the user in.
            "",
            Some(&authority_public),
        );
        let daemon = sandbox.start(ApprovesWithThePassphrase);
        (Self { sandbox, user, authority, sshd }, daemon)
    }

    /// Writes a certificate for the sandbox's key beside the key file, where the agent looks
    /// for it, signed by the authority for the current user and valid for `validity`
    /// (`ssh-keygen -V`). A second call renews it in place.
    fn issue(&self, openssh: &OpenSsh, serial: u64, validity: &str) {
        let issued = run_with_deadline(
            Command::new(&openssh.keygen)
                .args(["-q", "-s"])
                .arg(&self.authority)
                .args(["-I", CERTIFICATE_KEY_ID, "-n", &self.user, "-z", &serial.to_string()])
                .args(["-V", validity])
                .arg(&self.sandbox.public_key_file),
            &self.sandbox.directory,
            "ssh-keygen-issue",
            COMMAND_DEADLINE,
        );
        assert!(
            issued.succeeded(),
            "(ssh-keygen -s): expected a certificate for {} valid {validity} | received: {:?}, {}",
            self.sandbox.public_key_file.display(),
            issued.status,
            issued.stderr
        );
    }

    /// The certificate file the agent reads.
    fn certificate_file(&self) -> PathBuf {
        self.sandbox.home().join("id_ed25519-cert.pub")
    }

    /// A login as a user whose `ssh` takes whatever the agent lists.
    fn log_in(&self, openssh: &OpenSsh) -> Finished {
        self.log_in_offering(openssh, &Offer::EverythingTheAgentLists)
    }

    fn log_in_offering(&self, openssh: &OpenSsh, offer: &Offer<'_>) -> Finished {
        log_in_offering(
            openssh,
            &self.sandbox,
            &self.user,
            self.sshd.port,
            CERTIFICATE_ALGORITHMS,
            offer,
        )
    }

    /// The fingerprint of the authority's public key, as the agent and sshd write it.
    fn authority_fingerprint(&self) -> String {
        let line = fs::read_to_string(self.authority.with_extension("pub")).unwrap();
        PublicKeyInfo::from_openssh_line(&line).unwrap().fingerprint
    }

    /// Whether the audit log holds a signature with this key.
    fn has_signature_record(&self) -> bool {
        last_signature_with(&self.sandbox.audit_tail(), &self.sandbox.name).is_some()
    }

    /// The status the daemon answers to `chaveiro status`, without the warnings about a
    /// writable install: the tests run the agent from a build directory the user can write,
    /// so every daemon here carries them.
    fn status(&self) -> chaveiro_proto::DaemonStatus {
        let mut control =
            Client::new(Stream::connect(&self.sandbox.options.paths.control).unwrap());
        let mut status = match control.call(&Request::Status) {
            Ok(Response::Status(status)) => *status,
            other => panic!("(status): expected the daemon status | received: {other:?}"),
        };
        status.problems.retain(|problem| {
            !(problem.kind == Some(chaveiro_proto::ProblemKind::Helper)
                && problem.message.contains("can be written by your programs"))
        });
        status
    }
}

/// Fails the test unless the login was turned away, with the report that tells why not.
fn assert_turned_away(what: &str, login: &Finished, sshd: &Sshd) {
    assert!(
        login.status.is_some()
            && !login.succeeded()
            && login.stderr.contains("Permission denied")
            && !login.stdout.contains("ok-"),
        "{}",
        login_report(what, login, sshd)
    );
}

/// Fails the test unless the login worked.
fn assert_logged_in(what: &str, login: &Finished, setup: &CertificateSetup) {
    let expected = format!("ok-{CERTIFICATE_ALGORITHMS}");
    assert!(
        login.succeeded() && login.stdout.trim() == expected,
        "{}\n--- audit log:\n{:#?}",
        login_report(&format!("{what}: expected exit 0 and {expected:?}"), login, &setup.sshd),
        setup.sandbox.audit_tail()
    );
}

#[test]
fn a_certificate_beside_the_key_logs_in_where_the_plain_key_is_not_authorized() {
    let Some(openssh) = OpenSsh::requested() else { return };
    let (setup, _daemon) = CertificateSetup::start(&openssh, "certificate-login");
    setup.issue(&openssh, 4242, "-5m:+1h");

    let login = setup.log_in(&openssh);

    assert_logged_in("login with a certificate and no authorized_keys line", &login, &setup);
    let signed = setup.sandbox.signature_record();
    let authority = setup.authority_fingerprint();
    let recorded = signed.certificate.as_ref();
    assert_eq!(
        (
            signed.outcome,
            signed.subject_id.as_deref(),
            recorded.map(|certificate| certificate.key_id.as_str()),
            recorded.map(|certificate| certificate.serial),
            recorded.map(|certificate| certificate.authority.as_str()),
        ),
        (
            AuditOutcome::Allowed,
            Some(setup.sandbox.fingerprint().as_str()),
            Some(CERTIFICATE_KEY_ID),
            Some(4242),
            Some(authority.as_str()),
        ),
        "(audit): expected the signature with the key id, serial and authority of the certificate | received: {signed:?}"
    );
    // sshd accepted the certificate itself, not a line of authorized_keys.
    let accepted = format!(
        "Accepted certificate ID \"{CERTIFICATE_KEY_ID}\" (serial 4242) signed by ED25519 CA {authority}"
    );
    let log = setup.sshd.log();
    assert!(
        log.lines().any(|line| line.contains(&accepted)),
        "(sshd log): expected {accepted:?} | received:\n{log}"
    );
    assert!(
        setup.status().problems.is_empty(),
        "(status problems): expected none for a valid certificate | received: {:?}",
        setup.status().problems
    );
}

#[test]
fn identities_only_with_the_certificate_file_as_identity_offers_the_certificate() {
    let Some(openssh) = OpenSsh::requested() else { return };
    let (setup, _daemon) = CertificateSetup::start(&openssh, "certificate-identities-only");
    setup.issue(&openssh, 77, "-5m:+1h");
    let certificate_file = setup.certificate_file();

    let login = setup.log_in_offering(&openssh, &Offer::CertificateFileOnly(&certificate_file));

    assert_logged_in("IdentitiesOnly login with the certificate file as identity", &login, &setup);
}

#[test]
fn a_key_without_a_certificate_is_not_let_in_by_the_authority() {
    let Some(openssh) = OpenSsh::requested() else { return };
    let (setup, _daemon) = CertificateSetup::start(&openssh, "certificate-none");

    let login = setup.log_in(&openssh);

    assert_turned_away("plain key, no certificate, no authorized_keys line", &login, &setup.sshd);
    assert!(
        !setup.has_signature_record(),
        "(audit): expected no signature, since sshd turned the plain key away before asking for one"
    );
}

/// The agent looks at a certificate file at most once per interval, so a change is seen by
/// the first request after it.
fn wait_for_the_agent_to_look_again() {
    thread::sleep(RECHECK_INTERVAL + Duration::from_millis(300));
}

#[test]
fn an_expired_certificate_is_reported_and_a_renewed_file_is_picked_up_without_a_reload() {
    let Some(openssh) = OpenSsh::requested() else { return };
    let (setup, _daemon) = CertificateSetup::start(&openssh, "certificate-renewal");
    setup.issue(&openssh, 1, "-2h:-1h");

    let expired = setup.log_in(&openssh);

    assert_turned_away("expired certificate", &expired, &setup.sshd);
    let status = setup.status();
    let kinds: Vec<_> =
        status.problems.iter().map(|problem| (problem.kind, problem.subject.as_str())).collect();
    assert_eq!(
        kinds,
        [(Some(chaveiro_proto::ProblemKind::Certificate), "certified")],
        "(status): expected a certificate problem for the key | received: {:?}",
        status.problems
    );
    assert!(
        status.problems[0].message.contains(CERTIFICATE_KEY_ID),
        "(status message): expected the key id | received: {}",
        status.problems[0].message
    );

    // The authority issues a new certificate over the same file. No reload, no restart.
    setup.issue(&openssh, 2, "-5m:+1h");
    wait_for_the_agent_to_look_again();
    let renewed = setup.log_in(&openssh);
    assert_logged_in("login after the renewal", &renewed, &setup);
    let signed = setup.sandbox.signature_record();
    assert_eq!(
        signed.certificate.as_ref().map(|certificate| certificate.serial),
        Some(2),
        "(audit): expected the renewed certificate's serial | received: {signed:?}"
    );
    assert!(
        setup.status().problems.is_empty(),
        "(status problems after the renewal): expected none | received: {:?}",
        setup.status().problems
    );

    // Removing the file takes the certificate away again.
    fs::remove_file(setup.certificate_file()).unwrap();
    wait_for_the_agent_to_look_again();
    let removed = setup.log_in(&openssh);
    assert_turned_away("certificate removed", &removed, &setup.sshd);
}

#[test]
fn a_certificate_stops_working_when_it_expires_while_the_agent_runs() {
    let Some(openssh) = OpenSsh::requested() else { return };
    let (setup, _daemon) = CertificateSetup::start(&openssh, "certificate-expiry");
    setup.issue(&openssh, 9, "-5m:+8s");
    let issued = Instant::now();

    let before = setup.log_in(&openssh);
    assert_logged_in("login while the certificate is valid", &before, &setup);

    // ssh-keygen reads the clock before it signs, so the end is at most 8 s after `issued`.
    thread::sleep(
        (issued + Duration::from_millis(9_500)).saturating_duration_since(Instant::now()),
    );
    let after = setup.log_in(&openssh);
    assert_turned_away("login after the certificate expired", &after, &setup.sshd);
    let problems = setup.status().problems;
    assert!(
        problems
            .iter()
            .any(|problem| problem.kind == Some(chaveiro_proto::ProblemKind::Certificate)),
        "(status): expected a certificate problem after the end | received: {problems:?}"
    );
}

// --- The helpers' own tests, which need no OpenSSH ----------------------------------------

/// A directory of its own under the temp dir for a helper test, removed on drop.
struct ScratchDirectory(PathBuf);

impl ScratchDirectory {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir()
            .join(format!("chaveiro-sshd-helper-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn the_logins_run_only_when_the_variable_is_set_to_something_other_than_zero() {
    for (value, expected) in
        [(None, false), (Some(""), false), (Some("0"), false), (Some("1"), true)]
    {
        assert_eq!(
            logins_requested(value.map(OsStr::new)),
            expected,
            "({GATE_VARIABLE}={value:?}): expected requested = {expected}"
        );
    }
}

#[test]
fn programs_are_searched_on_the_path_then_in_the_sbin_directories() {
    let directories = search_directories(Some(OsStr::new("/opt/a:relative:/opt/b")));
    let expected: Vec<PathBuf> =
        ["/opt/a", "/opt/b"].into_iter().chain(SBIN_DIRECTORIES).map(PathBuf::from).collect();
    assert_eq!(
        directories, expected,
        "(PATH /opt/a:relative:/opt/b): expected relative entries dropped"
    );
    assert_eq!(search_directories(None), SBIN_DIRECTORIES.map(PathBuf::from).to_vec());
}

#[test]
fn a_program_is_found_only_as_an_executable_file() {
    let scratch = ScratchDirectory::new("find");
    let empty = scratch.0.join("empty");
    let tools = scratch.0.join("tools");
    fs::create_dir_all(&empty).unwrap();
    fs::create_dir_all(tools.join("a-directory")).unwrap();
    for (name, mode) in [("fake-sshd", 0o755), ("not-executable", 0o644)] {
        fs::write(tools.join(name), "#!/bin/sh\n").unwrap();
        fs::set_permissions(tools.join(name), fs::Permissions::from_mode(mode)).unwrap();
    }
    let directories = [empty, tools.clone()];

    assert_eq!(find_program("fake-sshd", &directories), Some(tools.join("fake-sshd")));
    for name in ["not-executable", "a-directory", "missing"] {
        assert_eq!(find_program(name, &directories), None, "({name}): expected not found");
    }
}

#[test]
fn a_command_run_with_a_deadline_reports_its_output_and_status() {
    let scratch = ScratchDirectory::new("run");
    let finished = run_with_deadline(
        Command::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]),
        &scratch.0,
        "three",
        COMMAND_DEADLINE,
    );
    assert_eq!(
        (
            finished.status.and_then(|status| status.code()),
            finished.stdout.as_str(),
            finished.stderr.as_str()
        ),
        (Some(3), "out\n", "err\n")
    );
    assert!(!finished.succeeded(), "(exit 3): expected a failure");
}

#[test]
fn a_command_past_its_deadline_is_killed() {
    let scratch = ScratchDirectory::new("deadline");
    let started = Instant::now();
    let finished = run_with_deadline(
        Command::new("sleep").arg("30"),
        &scratch.0,
        "sleep",
        Duration::from_millis(200),
    );
    assert!(
        finished.status.is_none(),
        "(sleep 30): expected it killed | received: {:?}",
        finished.status
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "(sleep 30): expected the kill at the deadline | received: {:?}",
        started.elapsed()
    );
}

#[test]
fn the_current_user_is_the_one_id_names() {
    let scratch = ScratchDirectory::new("user");
    let user = current_user(&scratch.0);
    assert!(
        !user.contains(char::is_whitespace),
        "(id -un): expected one name | received: {user:?}"
    );
}

#[test]
fn the_sshd_configuration_accepts_one_user_and_one_algorithm() {
    let settings = SshdSettings {
        host_key: Path::new("/tmp/x/ssh_host_ed25519_key"),
        authorized_keys: Path::new("/tmp/x/authorized_keys"),
        user: "ana",
        algorithm: "rsa-sha2-512",
        trusted_user_ca: None,
    };
    let config = sshd_config(2222, &settings);
    for line in [
        "ListenAddress 127.0.0.1:2222",
        "HostKey /tmp/x/ssh_host_ed25519_key",
        "AuthorizedKeysFile /tmp/x/authorized_keys",
        "AllowUsers ana",
        "PubkeyAcceptedAlgorithms rsa-sha2-512",
        "AuthenticationMethods publickey",
        "PasswordAuthentication no",
        "StrictModes no",
        "UsePAM no",
        "PidFile none",
    ] {
        assert!(
            config.lines().any(|written| written == line),
            "(sshd_config): expected the line {line:?} | received:\n{config}"
        );
    }
}

#[test]
fn the_sshd_configuration_trusts_an_authority_only_when_asked() {
    let settings = |trusted_user_ca| SshdSettings {
        host_key: Path::new("/tmp/x/ssh_host_ed25519_key"),
        authorized_keys: Path::new("/tmp/x/authorized_keys"),
        user: "ana",
        algorithm: CERTIFICATE_ALGORITHMS,
        trusted_user_ca,
    };

    let without = sshd_config(2222, &settings(None));
    assert!(
        !without.contains("TrustedUserCAKeys"),
        "(no authority): expected no TrustedUserCAKeys line | received:\n{without}"
    );
    let with = sshd_config(2222, &settings(Some(Path::new("/tmp/x/authority.pub"))));
    for line in [
        "TrustedUserCAKeys /tmp/x/authority.pub",
        "PubkeyAcceptedAlgorithms ssh-ed25519,ssh-ed25519-cert-v01@openssh.com",
    ] {
        assert!(
            with.lines().any(|written| written == line),
            "(authority given): expected the line {line:?} | received:\n{with}"
        );
    }
}

#[test]
fn sshd_is_ready_once_it_logs_the_port_it_listens_on() {
    let log = "Server listening on 127.0.0.1 port 2222.\nServer listening on :: port 22.\n";
    assert!(reports_listening(log, 2222), "(port 2222): expected ready | received:\n{log}");
    for port in [22, 222, 22222] {
        assert!(
            !reports_listening(log, port),
            "(port {port}): expected not ready | received:\n{log}"
        );
    }
    assert!(!reports_listening("", 2222), "(empty log): expected not ready");
}

#[test]
fn a_free_port_can_be_bound_on_loopback() {
    let port = free_port();
    assert_ne!(port, 0);
    let bound = TcpListener::bind(("127.0.0.1", port));
    assert!(bound.is_ok(), "(port {port}): expected it free | received: {bound:?}");
}

#[test]
fn the_newest_signature_of_a_key_is_the_one_read() {
    let record = |action, outcome, subject: &str| AuditRecord {
        time: "2026-12-09T00:00:00.000Z".to_owned(),
        event: AuditEvent { subject: Some(subject.to_owned()), ..AuditEvent::new(action, outcome) },
    };
    let records = [
        record(AuditAction::Sign, AuditOutcome::Denied, "deploy"),
        record(AuditAction::Sign, AuditOutcome::Allowed, "deploy"),
        record(AuditAction::Unlock, AuditOutcome::Allowed, "deploy"),
        record(AuditAction::Sign, AuditOutcome::Refused, "other"),
    ];
    let found = last_signature_with(&records, "deploy").map(|event| event.outcome);
    assert_eq!(found, Some(AuditOutcome::Allowed));
    assert!(last_signature_with(&records, "missing").is_none());
}
