// SPDX-License-Identifier: GPL-3.0-or-later

//! One run of the agent and the `chaveiro` commands in a sandbox, kept for the search: the
//! agent's files, its standard output and error, and those of every command.
//!
//! The agent is this test program started again as a child, running only
//! [`run_agent_child`]: the daemon with the log file and the debug lines the `chaveiro-agent`
//! executable turns on, and a dialog that answers from a file ([`FileScriptedApprover`]),
//! since no real dialog can be answered on a runner without a display.

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chaveiro_agent::daemon::{Daemon, Options, Replacements};
use chaveiro_agent::diagnostics;
use chaveiro_agent::vault::client::CredentialTokenStore;
use chaveiro_core::engine::Prompter;
use chaveiro_platform::credentials;
use chaveiro_platform::ipc::Stream;
use chaveiro_platform::paths::Paths;
use chaveiro_prompt_proto as prompt;
use chaveiro_ssh::agent::{Approver, AskOutcome};
use chaveiro_ssh_parse::wire::{Reader, Writer};
use chaveiro_vault::account::TokenStore;

use crate::search::{Finding, KnownSecret, findings_in};

/// The variable that makes this test program the agent of a run: the run's directory.
const AGENT_DIRECTORY_VARIABLE: &str = "CHAVEIRO_TEST_SECRET_SEARCH_AGENT_DIRECTORY";
/// The pipe prefix and credential namespace label of the run, beside the directory.
const AGENT_UNIQUE_VARIABLE: &str = "CHAVEIRO_TEST_SECRET_SEARCH_AGENT_UNIQUE";

/// The longest a command, the agent's start or its stop may take.
const DEADLINE: Duration = Duration::from_secs(60);

/// Where the search looks once the run is over.
#[derive(Debug, Clone, Copy)]
enum SearchedPlace {
    /// A file of the state directory that must exist, so that one renamed or moved fails
    /// here instead of passing unsearched. [`Self::Sandbox`] searches it.
    StateFile(&'static str),
    /// Every file of the sandbox but those under [`UNSEARCHED_SANDBOX_DIRECTORIES`]: the
    /// state, cache, configuration and runtime directories, the home directory, and any
    /// other directory the run made.
    Sandbox,
    /// The entries the agent kept in the system's credential store (Credential Manager, the
    /// Keychain; on Linux the files, which [`Self::Sandbox`] holds too), read before the
    /// run's `Drop` deletes them.
    CredentialStore,
    /// The agent's standard output and error.
    AgentOutput,
    /// The standard output and error of every command, but for the values a command was
    /// asked to print, on its standard output.
    CommandOutputs,
}

/// Every place the search looks in. A new output file is one more line.
const SEARCHED_PLACES: &[SearchedPlace] = &[
    SearchedPlace::StateFile("agent.log"),
    SearchedPlace::StateFile("audit.jsonl"),
    SearchedPlace::Sandbox,
    SearchedPlace::CredentialStore,
    SearchedPlace::AgentOutput,
    SearchedPlace::CommandOutputs,
];

/// The sandbox directories the search skips: what the run starts from (the database, the
/// key file) and the file the dialog types from, which hold the secrets on purpose.
const UNSEARCHED_SANDBOX_DIRECTORIES: &[&str] = &["inputs", "dialog"];

/// Where a file of the sandbox is named in a finding: `sandbox/` and its path in it.
const SANDBOX_PLACE: &str = "sandbox";

/// Where an entry of the credential store is named in a finding: this and its name.
const CREDENTIAL_STORE_PLACE: &str = "credential store";

/// The names the agent keeps tokens under in the credential store (see the account code
/// of `chaveiro-vault`). The stores have no listing on every system, so they are read by
/// name; a new entry is one more name here.
const CREDENTIAL_NAMES: &[&str] =
    &["session", "api-key", "remember-device", "quick-unlock", "quick-unlock-proof"];

/// The offline copies the agent keeps tokens for, under the cache directory: a server
/// account's and a KeePass database's. Each names its entries apart (see
/// `CredentialTokenStore`), so the same path must be given here as the daemon gives.
const TOKEN_COPIES: &[&[&str]] = &[&["vault"], &["vault", "keepass"]];

/// A user who approves every dialog and, when one asks for a secret, types the line in a
/// file of the run: the test changes it to type a wrong master password.
struct FileScriptedApprover {
    answer_file: PathBuf,
}

impl Approver for FileScriptedApprover {
    fn available(&self) -> Prompter {
        Prompter::Graphical
    }

    fn ask(
        &self,
        request: &prompt::PromptRequest,
        _cancelled: &dyn Fn() -> bool,
        respond: &mut dyn FnMut(prompt::PromptResponse) -> prompt::Verdict,
    ) -> AskOutcome {
        let secret = request.ask.needs_secret().then(|| {
            let typed = fs::read_to_string(&self.answer_file).unwrap_or_else(|error| {
                panic!(
                    "(dialog answer {}): expected a file | received: {error}",
                    self.answer_file.display()
                )
            });
            prompt::Secret::new(typed)
        });
        // Kept beside the answer, for a test that counts the questions.
        let asked = self.answer_file.with_file_name("asked");
        let mut log = fs::OpenOptions::new().create(true).append(true).open(asked).unwrap();
        writeln!(log, "{:?}", request.ask).unwrap();
        let response = prompt::PromptResponse {
            id: request.id.clone(),
            decision: prompt::Decision::Approve,
            secret,
            retention: None,
            burst: false,
            quick_unlock: None,
            sign_session: false,
        };
        // Told the secret was wrong, this user types the same one again, until the agent has
        // had enough.
        loop {
            match respond(response.clone()) {
                prompt::Verdict::Accepted => return AskOutcome::Answered,
                prompt::Verdict::Cancelled => return AskOutcome::Cancelled,
                prompt::Verdict::Rejected { .. } => {}
            }
        }
    }
}

/// The paths of the run in `directory`, the ones the agent child and the test both use.
fn sandboxed_paths(directory: &Path, unique: &str) -> Paths {
    Paths::sandboxed(directory, unique).unwrap_or_else(|error| {
        panic!(
            "(sandbox paths of {}): expected absolute paths | received: {error}",
            directory.display()
        )
    })
}

fn answer_file(directory: &Path) -> PathBuf {
    directory.join("dialog").join("master-password")
}

/// When this process was started as the agent of a run, serves until a `chaveiro stop` and
/// returns true. Returns false at once otherwise.
pub(crate) fn run_agent_child() -> bool {
    let (Some(directory), Some(unique)) =
        (std::env::var_os(AGENT_DIRECTORY_VARIABLE), std::env::var(AGENT_UNIQUE_VARIABLE).ok())
    else {
        return false;
    };
    let directory = PathBuf::from(directory);
    let paths = sandboxed_paths(&directory, &unique);
    // As `chaveiro-agent` does, with the debug lines on: they name items and keys, and are
    // the lines most likely to carry a value by mistake.
    diagnostics::set_level_from(Some("debug"));
    diagnostics::log_to_file(&paths.state_dir.join("agent.log")).unwrap();
    let options = Options { config_file: paths.config_file(), paths, home: directory.join("home") };
    let approver = FileScriptedApprover { answer_file: answer_file(&directory) };
    let replacements =
        Replacements { approver: Some(Box::new(approver)), ..Replacements::default() };
    let daemon = Daemon::start_replacing(&options, replacements).unwrap();
    let reason = daemon.wait();
    diagnostics::info(format_args!("stopping: {reason}"));
    true
}

/// What a command wrote, and the labels of the values it was asked to print.
struct CommandRecord {
    name: String,
    output: Output,
    prints: Vec<&'static str>,
}

/// The agent child, with threads that keep its standard output and error.
struct AgentChild {
    child: Child,
    stdout: JoinHandle<Vec<u8>>,
    stderr: JoinHandle<Vec<u8>>,
}

fn read_all(mut stream: impl Read + Send + 'static) -> JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stream.read_to_end(&mut bytes);
        bytes
    })
}

/// A run's sandbox: its directories, the agent and the outputs, removed on drop.
pub(crate) struct SecretSearchRun {
    directory: PathBuf,
    unique: String,
    pub(crate) paths: Paths,
    agent: Option<AgentChild>,
    agent_output: Option<(Vec<u8>, Vec<u8>)>,
    commands: Vec<CommandRecord>,
}

impl SecretSearchRun {
    /// A sandbox with `config` as the agent's configuration. `label` names the run.
    pub(crate) fn new(label: &str, config: &str) -> Self {
        let unique = format!("chaveiro-secret-search-{label}-{}", std::process::id());
        let directory = Paths::sandbox_base_directory().join(&unique);
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(directory.join("home")).unwrap();
        fs::create_dir_all(answer_file(&directory).parent().unwrap()).unwrap();
        let paths = sandboxed_paths(&directory, &unique);
        let config_file = paths.config_file();
        fs::create_dir_all(config_file.parent().unwrap()).unwrap();
        fs::write(&config_file, config).unwrap();
        Self { directory, unique, paths, agent: None, agent_output: None, commands: Vec::new() }
    }

    /// A directory of the sandbox outside the searched ones, for what the run starts from,
    /// such as the database.
    pub(crate) fn outside_the_search(&self, name: &str) -> PathBuf {
        let path = self.directory.join("inputs").join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        path
    }

    /// What the dialog types the next time it is asked for a secret.
    pub(crate) fn dialog_types(&self, secret: &str) {
        fs::write(answer_file(&self.directory), secret).unwrap();
    }

    /// What the dialog was asked, one line per question.
    pub(crate) fn questions(&self) -> Vec<String> {
        let asked = answer_file(&self.directory).with_file_name("asked");
        let lines = fs::read_to_string(asked).unwrap_or_default();
        lines.lines().map(str::to_owned).collect()
    }

    /// Whether the sandbox's home directory holds `name`.
    pub(crate) fn in_the_home_directory(&self, name: &str) -> bool {
        self.directory.join("home").join(name).exists()
    }

    /// Runs `git` in the sandbox with `config` as its only configuration and the built
    /// `chaveiro` first in `PATH`.
    pub(crate) fn git(&mut self, config: &Path, arguments: &[&str]) -> Output {
        let mut command = Command::new("git");
        command.args(arguments).current_dir(self.directory.join("home"));
        self.sandbox_environment(&mut command);
        let built = Path::new(env!("CARGO_BIN_EXE_chaveiro")).parent().unwrap();
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let path = std::iter::once(built.to_path_buf()).chain(std::env::split_paths(&inherited));
        command
            .env("PATH", std::env::join_paths(path).unwrap())
            .env("GIT_CONFIG_GLOBAL", config)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        for name in ["GIT_ASKPASS", "SSH_ASKPASS", "GIT_CONFIG_COUNT", "GIT_DIR"] {
            command.env_remove(name);
        }
        self.finish(command, format!("`git {}`", arguments.join(" ")), None, &[])
    }

    /// The variables that point a program at this sandbox and nowhere else.
    fn sandbox_environment(&self, command: &mut Command) {
        let text = |name: &str| self.directory.join(name).display().to_string().replace('\\', "/");
        command
            .env("CHAVEIRO_CONFIG_DIR", text("config"))
            .env("CHAVEIRO_STATE_DIR", text("state"))
            .env("CHAVEIRO_CACHE_DIR", text("cache"))
            .env("CHAVEIRO_RUNTIME_DIR", text("run"))
            .env("CHAVEIRO_PIPE_PREFIX", &self.unique)
            .env(credentials::TEST_RUN_VARIABLE, "1")
            .env("SSH_AUTH_SOCK", self.paths.agent.identity_agent())
            .env("HOME", text("home"))
            .env("USERPROFILE", text("home"))
            .env("NO_COLOR", "1");
    }

    /// Starts the agent and waits until its control channel answers.
    pub(crate) fn start_agent(&mut self, test_name: &str) {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([test_name, "--exact", "--nocapture", "--test-threads", "1"])
            .env(AGENT_DIRECTORY_VARIABLE, &self.directory)
            .env(AGENT_UNIQUE_VARIABLE, &self.unique)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.sandbox_environment(&mut command);
        let mut child = command.spawn().unwrap();
        let stdout = read_all(child.stdout.take().unwrap());
        let stderr = read_all(child.stderr.take().unwrap());
        self.agent = Some(AgentChild { child, stdout, stderr });
        let started = Instant::now();
        while Stream::connect(&self.paths.control).is_err() {
            let agent = self.agent.as_mut().unwrap();
            if agent.child.try_wait().unwrap().is_some() || started.elapsed() > DEADLINE {
                let (_, stderr) = self.collect_agent_output();
                panic!(
                    "(agent of the run): expected its control channel to answer | received: \
                     none after {:?}; stderr: {}",
                    started.elapsed(),
                    String::from_utf8_lossy(&stderr)
                );
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// Ends the agent's process, by force when it outlived `chaveiro stop`, and keeps its
    /// output.
    fn collect_agent_output(&mut self) -> (Vec<u8>, Vec<u8>) {
        let Some(mut agent) = self.agent.take() else {
            return self.agent_output.clone().unwrap_or_default();
        };
        let started = Instant::now();
        while agent.child.try_wait().unwrap().is_none() && started.elapsed() < DEADLINE {
            thread::sleep(Duration::from_millis(20));
        }
        let _ = agent.child.kill();
        let _ = agent.child.wait();
        let output = (agent.stdout.join().unwrap(), agent.stderr.join().unwrap());
        self.agent_output = Some(output.clone());
        output
    }

    /// Stops the agent with `chaveiro stop` and waits for its process to end.
    pub(crate) fn stop_agent(&mut self) {
        let stopped = self.chaveiro(&["stop"], None, &[]);
        assert_eq!(stopped.status.code(), Some(0), "(chaveiro stop): expected status 0");
        let started = Instant::now();
        let agent = self.agent.as_mut().unwrap();
        while agent.child.try_wait().unwrap().is_none() {
            assert!(
                started.elapsed() < DEADLINE,
                "(agent after chaveiro stop): expected it to end"
            );
            thread::sleep(Duration::from_millis(20));
        }
        self.collect_agent_output();
    }

    /// Runs `chaveiro` with `arguments` and `stdin`, and keeps what it wrote. `prints` are
    /// the labels of the values it is asked to print on standard output.
    pub(crate) fn chaveiro(
        &mut self,
        arguments: &[&str],
        stdin: Option<&str>,
        prints: &[&'static str],
    ) -> Output {
        let name = format!("`chaveiro {}`", arguments.join(" "));
        let mut command = Command::new(env!("CARGO_BIN_EXE_chaveiro"));
        command.args(arguments);
        self.sandbox_environment(&mut command);
        self.finish(command, name, stdin, prints)
    }

    /// Runs `command` to its end within [`DEADLINE`], and keeps what it wrote.
    fn finish(
        &mut self,
        mut command: Command,
        name: String,
        stdin: Option<&str>,
        prints: &[&'static str],
    ) -> Output {
        command
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        if let Some(text) = stdin {
            child.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        }
        let stdout = read_all(child.stdout.take().unwrap());
        let stderr = read_all(child.stderr.take().unwrap());
        let started = Instant::now();
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > DEADLINE {
                let _ = child.kill();
                panic!("({name}): expected it to end | received: still running after {DEADLINE:?}");
            }
            thread::sleep(Duration::from_millis(20));
        };
        let output =
            Output { status, stdout: stdout.join().unwrap(), stderr: stderr.join().unwrap() };
        self.commands.push(CommandRecord { name, output: output.clone(), prints: prints.to_vec() });
        output
    }

    /// Runs `chaveiro` as [`Self::chaveiro`] does and fails unless it exits with `status`.
    /// Returns its standard output.
    pub(crate) fn chaveiro_expecting(
        &mut self,
        status: i32,
        arguments: &[&str],
        stdin: Option<&str>,
        prints: &[&'static str],
    ) -> String {
        let output = self.chaveiro(arguments, stdin, prints);
        // The output may hold a value the command was asked to print: the message names
        // only what went wrong.
        assert_eq!(
            output.status.code(),
            Some(status),
            "(`chaveiro {}` exit status): expected {status} | received: {:?}; stderr: {}",
            arguments.join(" "),
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// Sends one ssh-agent request and returns the reply without its length.
    fn agent_request(&self, body: &[u8]) -> Vec<u8> {
        let mut stream = Stream::connect(&self.paths.agent).unwrap();
        let mut frame = Vec::new();
        Writer::new(&mut frame).string(body);
        stream.write_all(&frame).unwrap();
        let mut length = [0_u8; 4];
        stream.read_exact(&mut length).unwrap();
        let mut reply = vec![0_u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut reply).unwrap();
        reply
    }

    /// Has the agent sign a file digest, as `ssh-keygen -Y sign` does, with each key it
    /// lists. Returns how many signed.
    pub(crate) fn sign_with_every_key(&self) -> usize {
        let reply = self.agent_request(&[11]);
        let mut reader = Reader::new(&reply);
        assert_eq!(
            reader.u8("type").unwrap(),
            12,
            "(identities reply): expected IDENTITIES_ANSWER 12"
        );
        let blobs: Vec<Vec<u8>> = (0..reader.u32("count").unwrap())
            .map(|_| {
                let blob = reader.string("blob").unwrap().to_vec();
                reader.string("comment").unwrap();
                blob
            })
            .collect();
        let mut data = b"SSHSIG".to_vec();
        Writer::new(&mut data).string(b"file").string(b"").string(b"sha512").string(&[7; 64]);
        blobs
            .iter()
            .filter(|blob| {
                let mut sign = Vec::new();
                Writer::new(&mut sign).u8(13).string(blob).string(&data).u32(0);
                self.agent_request(&sign).first() == Some(&14)
            })
            .count()
    }

    /// The token the agent kept under `name` in the run's credential store for any of its
    /// offline copies, read as the agent reads it. The store is the one the agent picked:
    /// Credential Manager or the Keychain under the run's test namespace, files under the
    /// sandbox's state directory on Linux.
    pub(crate) fn stored_credential(&self, name: &str) -> Option<Vec<u8>> {
        TOKEN_COPIES.iter().find_map(|parts| {
            let copy =
                parts.iter().fold(self.paths.cache_dir.clone(), |path, part| path.join(part));
            let store =
                credentials::default_store(&self.paths.state_dir, &self.paths.credential_namespace);
            let entry = CredentialTokenStore::new(store, &copy).get(name).unwrap_or_else(|error| {
                panic!("(credential store entry {name}): expected it readable | received: {error}")
            });
            entry.map(|secret| secret.to_vec())
        })
    }

    /// Searches every place of [`SEARCHED_PLACES`] for `secrets`, once the agent stopped.
    /// `kept_on_purpose` are (label, place pattern) pairs a value is stored in by design;
    /// see [`place_matches`].
    pub(crate) fn search(
        &self,
        secrets: &[KnownSecret],
        kept_on_purpose: &[(&str, &str)],
    ) -> BTreeSet<Finding> {
        let Some((agent_stdout, agent_stderr)) = self.agent_output.as_ref() else {
            panic!("(agent output): expected the search to run after stop_agent | received: none");
        };
        let mut places: Vec<(String, Vec<u8>, Vec<&str>)> = Vec::new();
        let mut missing = Vec::new();
        for place in SEARCHED_PLACES {
            match *place {
                SearchedPlace::StateFile(name) => {
                    if let Err(error) = fs::metadata(self.paths.state_dir.join(name)) {
                        missing.push(format!("state dir/{name}: {error}"));
                    }
                }
                SearchedPlace::Sandbox => {
                    for (relative, bytes) in
                        files_under_except(&self.directory, UNSEARCHED_SANDBOX_DIRECTORIES)
                    {
                        places.push((format!("{SANDBOX_PLACE}/{relative}"), bytes, Vec::new()));
                    }
                }
                SearchedPlace::CredentialStore => {
                    for name in CREDENTIAL_NAMES {
                        if let Some(bytes) = self.stored_credential(name) {
                            let place = format!("{CREDENTIAL_STORE_PLACE}/{name}");
                            places.push((place, bytes, Vec::new()));
                        }
                    }
                }
                SearchedPlace::AgentOutput => {
                    places.push((
                        "the agent's stdout".to_owned(),
                        agent_stdout.clone(),
                        Vec::new(),
                    ));
                    places.push((
                        "the agent's stderr".to_owned(),
                        agent_stderr.clone(),
                        Vec::new(),
                    ));
                }
                SearchedPlace::CommandOutputs => {
                    for command in &self.commands {
                        let stdout = format!("the stdout of {}", command.name);
                        places.push((
                            stdout,
                            command.output.stdout.clone(),
                            command.prints.clone(),
                        ));
                        let stderr = format!("the stderr of {}", command.name);
                        places.push((stderr, command.output.stderr.clone(), Vec::new()));
                    }
                }
            }
        }
        assert!(
            missing.is_empty(),
            "(searched files): expected each to exist | received: {missing:?}"
        );
        let mut findings = BTreeSet::new();
        for (place, bytes, mut allowed) in places {
            allowed.extend(
                kept_on_purpose
                    .iter()
                    .filter(|(_, pattern)| place_matches(&place, pattern))
                    .map(|(label, _)| *label),
            );
            findings.extend(findings_in(&place, &bytes, secrets, &allowed));
        }
        findings
    }
}

/// Whether `place` matches `pattern`, where each `*` stands for any text, empty included,
/// and the rest must be there as written. The token files carry a hash of their offline
/// copy and a part number in their names, which a pattern skips over.
pub(crate) fn place_matches(place: &str, pattern: &str) -> bool {
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or_default();
    let Some(mut rest) = place.strip_prefix(first) else { return false };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else { return rest.is_empty() };
    for piece in middle {
        let Some(at) = rest.find(piece) else { return false };
        rest = &rest[at + piece.len()..];
    }
    rest.ends_with(last)
}

/// Every regular file under `root`, by its path relative to it with `/` between the parts,
/// but those under the directories of `root` named in `skipped`. A directory that does not
/// exist has none. Sockets and other special files are no regular files.
fn files_under_except(root: &Path, skipped: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else { continue };
        for entry in entries.map(Result::unwrap) {
            let kind = entry.file_type().unwrap();
            let skipped_here = directory == root
                && skipped.iter().any(|name| entry.file_name() == std::ffi::OsStr::new(name));
            if kind.is_dir() && skipped_here {
                continue;
            }
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                let relative = entry.path().strip_prefix(root).unwrap().to_owned();
                let relative = relative.to_string_lossy().replace('\\', "/");
                files.push((relative, fs::read(entry.path()).unwrap()));
            }
        }
    }
    files.sort();
    files
}

impl Drop for SecretSearchRun {
    fn drop(&mut self) {
        if let Some(mut agent) = self.agent.take() {
            let _ = agent.child.kill();
            let _ = agent.child.wait();
        }
        // On Windows the vault's tokens live in Credential Manager, under the run's test
        // namespace: delete them, passed or failed.
        let _ = credentials::delete_test_namespace(&self.paths.credential_namespace);
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_under_lists_nested_files_by_relative_path_and_skips_a_missing_root() {
        let root =
            std::env::temp_dir().join(format!("chaveiro-files-under-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("vault").join("deep")).unwrap();
        fs::create_dir_all(root.join("inputs")).unwrap();
        fs::create_dir_all(root.join("vault").join("inputs")).unwrap();
        fs::write(root.join("agent.log"), "a").unwrap();
        fs::write(root.join("vault").join("deep").join("index.json"), "b").unwrap();
        fs::write(root.join("inputs").join("work.kdbx"), "c").unwrap();
        fs::write(root.join("vault").join("inputs").join("nested"), "d").unwrap();
        let listed = files_under_except(&root, &["inputs"]);
        let missing = files_under_except(&root.join("absent"), &[]);
        let _ = fs::remove_dir_all(&root);
        // Only the top-level `inputs` is skipped: a directory of that name deeper down is
        // something the run made.
        assert_eq!(
            listed,
            [
                ("agent.log".to_owned(), b"a".to_vec()),
                ("vault/deep/index.json".to_owned(), b"b".to_vec()),
                ("vault/inputs/nested".to_owned(), b"d".to_vec()),
            ]
        );
        assert_eq!(missing, []);
    }

    /// A secret the run left in the runtime or the home directory is found, and one in
    /// what the run starts from is not. The search used to cover the state, cache and
    /// configuration directories only.
    #[test]
    fn the_search_covers_the_runtime_and_home_directories_and_skips_the_inputs() {
        const VALUE: &str = "planted-secret-Rk4vN8qZ2m";
        let mut run = SecretSearchRun::new("sandbox-coverage", "");
        fs::create_dir_all(&run.paths.state_dir).unwrap();
        for log in ["agent.log", "audit.jsonl"] {
            fs::write(run.paths.state_dir.join(log), "").unwrap();
        }
        fs::create_dir_all(run.directory.join("run")).unwrap();
        fs::write(run.directory.join("run").join("leftover"), VALUE).unwrap();
        fs::write(run.directory.join("home").join(".history"), VALUE).unwrap();
        fs::write(run.outside_the_search("database"), VALUE).unwrap();
        run.dialog_types(VALUE);
        run.agent_output = Some((Vec::new(), Vec::new()));
        let places: BTreeSet<String> = run
            .search(&[KnownSecret::new("planted", VALUE)], &[])
            .into_iter()
            .map(|finding| finding.place)
            .collect();
        assert_eq!(
            places,
            BTreeSet::from(["sandbox/home/.history".to_owned(), "sandbox/run/leftover".to_owned()]),
            "(places of the planted value): expected the runtime and home directories only"
        );
    }

    #[test]
    fn a_place_pattern_skips_what_each_star_stands_for_and_matches_the_rest_exactly() {
        let pattern = "sandbox/state/credentials/vault.*.session.*";
        for (place, expected) in [
            ("sandbox/state/credentials/vault.0123abcd.session.0", true),
            ("sandbox/state/credentials/vault.0123abcd.session.", true),
            ("sandbox/state/credentials/vault.0123abcd.api-key.0", false),
            ("sandbox/state/agent.log", false),
        ] {
            assert_eq!(
                place_matches(place, pattern),
                expected,
                "(place {place} against {pattern}): expected a match: {expected}"
            );
        }
        assert!(place_matches("credential store/api-key", "credential store/api-key"));
        assert!(
            !place_matches("credential store/api-key-old", "credential store/api-key"),
            "(pattern without a star): expected the whole place to match, not a prefix"
        );
    }

    /// An entry of the credential store is searched, under its name, before the run's
    /// `Drop` deletes it.
    #[test]
    fn the_search_reads_the_credential_store_entries() {
        const VALUE: &str = "planted-token-Wc5tH9xL3p";
        let mut run = SecretSearchRun::new("store-coverage", "");
        fs::create_dir_all(&run.paths.state_dir).unwrap();
        for log in ["agent.log", "audit.jsonl"] {
            fs::write(run.paths.state_dir.join(log), "").unwrap();
        }
        // Written as the agent writes an account's session, in parts behind a length line.
        let store =
            credentials::default_store(&run.paths.state_dir, &run.paths.credential_namespace);
        CredentialTokenStore::new(store, &run.paths.cache_dir.join("vault"))
            .set("session", VALUE.as_bytes())
            .unwrap();
        run.agent_output = Some((Vec::new(), Vec::new()));
        let places: BTreeSet<String> = run
            .search(&[KnownSecret::new("planted", VALUE)], &[])
            .into_iter()
            .map(|finding| finding.place)
            .collect();
        assert!(
            places.contains("credential store/session"),
            "(places of the planted value): expected credential store/session | received: \
             {places:?}"
        );
    }
}
