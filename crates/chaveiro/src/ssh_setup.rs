// SPDX-License-Identifier: GPL-3.0-or-later

//! `chaveiro ssh setup --apply` and `--undo`: the settings that point `ssh` and git at the
//! agent, written for the user and taken back.
//!
//! What is written: a marked block at the top of `~/.ssh/config`, on Windows the user's
//! `SSH_AUTH_SOCK`, and git's global settings. Each value that was there before is kept in
//! `ssh-setup.json` in the state directory, so that undoing puts it back. A value the user
//! changed since is theirs and is left as it is.

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use chaveiro_core::display_text::without_disguises;
use chaveiro_i18n::tr;
use chaveiro_platform::config_file::ConfigFile;
use chaveiro_platform::user_environment::{EnvironmentValue, UserEnvironment};
use chaveiro_proto::SshKey;
use serde::{Deserialize, Serialize};

/// The first line of the block in `~/.ssh/config`.
const BLOCK_BEGIN: &str = "# >>> chaveiro >>>";
/// The last line of the block.
const BLOCK_END: &str = "# <<< chaveiro <<<";
/// The environment variable `ssh-add` and git's signing read.
const AUTH_SOCK: &str = "SSH_AUTH_SOCK";

/// The `ssh` and `ssh-keygen` of one OpenSSH installation on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSsh {
    directory: PathBuf,
}

impl OpenSsh {
    /// `ssh.exe`, with the forward slashes git takes.
    #[must_use]
    pub fn ssh(&self) -> String {
        self.program("ssh.exe")
    }

    /// `ssh-keygen.exe`, which git signs with.
    #[must_use]
    pub fn keygen(&self) -> String {
        self.program("ssh-keygen.exe")
    }

    fn program(&self, name: &str) -> String {
        self.directory.join(name).display().to_string().replace('\\', "/")
    }

    /// The first of `directories` that holds both programs.
    #[must_use]
    pub fn first_of(directories: &[PathBuf]) -> Option<Self> {
        directories
            .iter()
            .find(|directory| {
                directory.join("ssh.exe").is_file() && directory.join("ssh-keygen.exe").is_file()
            })
            .map(|directory| Self { directory: directory.clone() })
    }

    /// The installation git should use: one in Program Files, which is installed apart from
    /// Windows and newer than its own, before the one in System32.
    #[must_use]
    pub fn detect(variable: &dyn Fn(&str) -> Option<OsString>) -> Option<Self> {
        // `ProgramW6432` is the 64-bit folder, also for a 32-bit process.
        let program_files = variable("ProgramW6432").or_else(|| variable("ProgramFiles"));
        let directories: Vec<PathBuf> = [
            program_files.map(|folder| PathBuf::from(folder).join("OpenSSH")),
            variable("SystemRoot").map(|root| PathBuf::from(root).join("System32").join("OpenSSH")),
        ]
        .into_iter()
        .flatten()
        .collect();
        Self::first_of(&directories)
    }
}

/// `path` as git needs it in `core.sshCommand`, which it hands to a shell: in single quotes
/// when it holds anything a shell would read.
#[must_use]
pub fn shell_word(path: &str) -> String {
    let plain =
        path.chars().all(|c| c.is_alphanumeric() || matches!(c, '/' | ':' | '.' | '_' | '-' | '~'));
    if plain { path.to_owned() } else { format!("'{}'", path.replace('\'', r"'\''")) }
}

/// Git's global settings.
pub trait GitConfig {
    /// Every value of `key`, in the file's order; none when it is not set.
    ///
    /// # Errors
    ///
    /// The message for a git that cannot run or a file it cannot read.
    fn values(&self, key: &str) -> Result<Vec<String>, String>;

    /// Makes `values` the values of `key`; none removes it.
    ///
    /// # Errors
    ///
    /// The message for a git that cannot run or a file it cannot write.
    fn replace(&self, key: &str, values: &[String]) -> Result<(), String>;
}

/// [`GitConfig`] through the `git` program.
#[derive(Debug, Default)]
pub struct GitCli {
    /// Used instead of the user's global file: for tests.
    global_file: Option<PathBuf>,
}

impl GitCli {
    /// The user's global settings, or `None` when there is no `git` to run.
    #[must_use]
    pub fn found() -> Option<Self> {
        let git = Self::default();
        git.run(&["--version"]).is_ok().then_some(git)
    }

    /// The settings in `file` in place of the user's.
    #[must_use]
    pub fn with_global_file(file: PathBuf) -> Self {
        Self { global_file: Some(file) }
    }

    fn run(&self, arguments: &[&str]) -> Result<(Option<i32>, String), String> {
        let mut command = Command::new("git");
        if arguments.first() != Some(&"--version") {
            command.args(["config", "--global"]);
        }
        command.args(arguments);
        if let Some(file) = &self.global_file {
            command.env("GIT_CONFIG_GLOBAL", file);
        }
        // Away from the current folder: git looks for a repository there even for a global
        // setting, and fails on a broken one.
        let home = self.global_file.as_deref().and_then(Path::parent).map(Path::to_path_buf);
        if let Some(directory) = home.or_else(std::env::home_dir).filter(|home| home.is_dir()) {
            command.current_dir(directory);
        }
        let output = command
            .output()
            .map_err(|error| format!("(git): expected it to run | received: {error}"))?;
        let status = output.status.code();
        // 1 is `--get-all` of a key that is not set, and 5 `--unset-all` of one.
        if !matches!(status, Some(0 | 1 | 5)) {
            return Err(format!(
                "(git config {}): expected success | received: {}: {}",
                arguments.join(" "),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok((status, String::from_utf8_lossy(&output.stdout).into_owned()))
    }
}

impl GitConfig for GitCli {
    fn values(&self, key: &str) -> Result<Vec<String>, String> {
        let (status, out) = self.run(&["--null", "--get-all", key])?;
        if status != Some(0) {
            return Ok(Vec::new());
        }
        Ok(out.split_terminator('\0').map(str::to_owned).collect())
    }

    fn replace(&self, key: &str, values: &[String]) -> Result<(), String> {
        let Some((first, rest)) = values.split_first() else {
            return self.run(&["--unset-all", key]).map(|_| ());
        };
        let write = |option: &str, value: &str| match self.run(&[option, key, value])? {
            (Some(0), _) => Ok(()),
            (status, _) => Err(format!(
                "(git config {option} {key}): expected success | received: status {status:?}"
            )),
        };
        // In one step, so that a failure never leaves the key unset.
        write("--replace-all", first)?;
        rest.iter().try_for_each(|value| write("--add", value))
    }
}

/// One setting this command writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Setting {
    /// The block in `~/.ssh/config`.
    SshConfig,
    /// A variable of the user's environment.
    Environment(String),
    /// A key of git's global settings.
    Git(String),
}

impl Setting {
    /// The setting as the user knows it.
    fn label(&self) -> String {
        match self {
            Self::SshConfig => "~/.ssh/config".to_owned(),
            Self::Environment(name) => name.clone(),
            Self::Git(key) => format!("git {key}"),
        }
    }
}

/// What was written for one setting, and what was there before.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    setting: Setting,
    previous: Vec<String>,
    /// The environment variable held `%NAME%` references before.
    #[serde(default)]
    previous_expands: bool,
    written: String,
    /// What earlier runs wrote, while a run is in progress: until `written` is in place, one
    /// of these may still be there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    earlier: Vec<String>,
}

impl Record {
    /// Whether `current` came from this command.
    fn wrote(&self, current: &[String]) -> bool {
        let [current] = current else { return false };
        *current == self.written || self.earlier.contains(current)
    }

    /// Makes `value` what is written, and keeps what may be there until it is.
    fn will_write(&mut self, value: String) {
        self.earlier.retain(|earlier| *earlier != value);
        let before = std::mem::replace(&mut self.written, value);
        if before != self.written && !self.earlier.contains(&before) {
            self.earlier.push(before);
        }
    }
}

/// `records` once every setting holds what was written last.
fn finished(records: &[Record]) -> Vec<Record> {
    records.iter().map(|record| Record { earlier: Vec::new(), ..record.clone() }).collect()
}

/// Where the settings are.
pub struct Targets<'a> {
    /// `~/.ssh/config`.
    pub ssh_config: PathBuf,
    /// Where the earlier values are kept.
    pub state_file: PathBuf,
    /// Git's settings; `None` without git.
    pub git: Option<&'a dyn GitConfig>,
    /// The user's environment variables; `None` where a shell profile sets them.
    pub environment: Option<&'a dyn UserEnvironment>,
}

/// What the settings should say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// `IdentityAgent` in `~/.ssh/config`.
    pub identity_agent: String,
    /// `SSH_AUTH_SOCK`, where the environment is written.
    pub auth_sock: String,
    /// The OpenSSH git should use; `None` leaves git's `ssh` as it is.
    pub openssh: Option<OpenSsh>,
    /// The public key git signs with; `None` leaves signing as it is.
    pub signing_key: Option<String>,
}

/// The settings `wanted` comes to, with their values.
fn settings(wanted: &Wanted, targets: &Targets<'_>) -> Vec<(Setting, String)> {
    let mut all = vec![(Setting::SshConfig, block(&wanted.identity_agent))];
    if targets.environment.is_some() {
        all.push((Setting::Environment(AUTH_SOCK.to_owned()), wanted.auth_sock.clone()));
    }
    if targets.git.is_some() {
        let git = |key: &str, value: String| (Setting::Git(key.to_owned()), value);
        if let Some(openssh) = &wanted.openssh {
            all.push(git("core.sshCommand", shell_word(&openssh.ssh())));
            // Run directly, without a shell: quotes would be part of the name.
            all.push(git("gpg.ssh.program", openssh.keygen()));
        }
        if let Some(key) = &wanted.signing_key {
            all.push(git("gpg.format", "ssh".to_owned()));
            all.push(git("user.signingkey", format!("key::{key}")));
        }
    }
    all
}

/// The block for `~/.ssh/config`, its lines joined by `\n`.
fn block(identity_agent: &str) -> String {
    let value = if identity_agent.contains(char::is_whitespace) {
        format!("\"{identity_agent}\"")
    } else {
        identity_agent.to_owned()
    };
    format!(
        "{BLOCK_BEGIN}\n# `chaveiro ssh setup --undo` removes this block.\nHost *\n    \
         IdentityAgent {value}\n{BLOCK_END}"
    )
}

/// `text` without its chaveiro block and the blank line after it, and the block's lines.
fn split_block(text: &str) -> Result<(String, Option<String>), String> {
    let mut rest = String::new();
    let mut block: Vec<&str> = Vec::new();
    let (mut inside, mut found, mut just_closed) = (false, false, false);
    for line in text.split_inclusive('\n') {
        let bare = line.trim_end_matches(['\r', '\n']);
        if !inside && !found && bare == BLOCK_BEGIN {
            inside = true;
            block.push(bare);
            continue;
        }
        if inside {
            block.push(bare);
            if bare == BLOCK_END {
                (inside, found, just_closed) = (false, true, true);
            }
            continue;
        }
        if !(just_closed && bare.is_empty()) {
            rest.push_str(line);
        }
        just_closed = false;
    }
    if inside {
        return Err(format!(
            "(~/.ssh/config): expected a line \"{BLOCK_END}\" after \"{BLOCK_BEGIN}\" | \
             received: none; remove the block by hand"
        ));
    }
    Ok((rest, found.then(|| block.join("\n"))))
}

/// An `IdentityAgent` of the user's own, which the block at the top of the file overrides:
/// `ssh` uses the first value it finds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Overridden {
    /// The `Host` or `Match` line it is under; `None` before the first.
    section: Option<String>,
    line: String,
}

/// The `IdentityAgent` lines of `text` outside the chaveiro block. Files it names with
/// `Include` are not read.
fn identity_agents_elsewhere(text: &str) -> Result<Vec<Overridden>, String> {
    let (rest, _) = split_block(text.strip_prefix('\u{feff}').unwrap_or(text))?;
    let mut section = None;
    let mut found = Vec::new();
    for line in rest.lines().map(str::trim) {
        // Keywords take any case, and `=` as well as space before the value.
        let keyword = line.split(|c: char| c.is_whitespace() || c == '=').next();
        let keyword = keyword.unwrap_or_default().to_ascii_lowercase();
        match keyword.as_str() {
            "host" | "match" => section = Some(line.to_owned()),
            "identityagent" => {
                found.push(Overridden { section: section.clone(), line: line.to_owned() });
            }
            _ => {}
        }
    }
    Ok(found)
}

/// What the preview says of each line the block overrides.
fn describe_overridden(overridden: &[Overridden]) -> String {
    let mut out = String::new();
    for Overridden { section, line } in overridden {
        out.push_str(&match section {
            Some(section) => tr!(
                "  ~/.ssh/config, under {section}: ssh will use chaveiro there instead of\n      {line}",
                section = section,
                line = line
            ),
            None => tr!(
                "  ~/.ssh/config, before any Host or Match: ssh will use chaveiro instead of\n      {line}",
                line = line
            ),
        });
        out.push('\n');
    }
    out
}

/// `text` with `block` at its top, in the line ending of `text`, or without a block.
fn with_block(text: &str, block: Option<&str>) -> Result<String, String> {
    let (bom, text) = text.strip_prefix('\u{feff}').map_or(("", text), |rest| ("\u{feff}", rest));
    let (rest, _) = split_block(text)?;
    let Some(block) = block else { return Ok(format!("{bom}{rest}")) };
    let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
    let mut out = format!("{bom}{}{newline}", block.replace('\n', newline));
    if !rest.is_empty() {
        out.push_str(newline);
        out.push_str(&rest);
    }
    Ok(out)
}

fn read_text(path: &Path) -> Result<Option<String>, String> {
    ConfigFile::new(path).read().map_err(|error| {
        format!("({}): expected a file that can be read | received: {error}", path.display())
    })
}

fn write_text(path: &Path, text: &str) -> Result<(), String> {
    let failed = |error: io::Error| {
        format!("({}): expected a file that can be written | received: {error}", path.display())
    };
    // `ssh` wants its directory private, and a new one would follow the umask.
    #[cfg(unix)]
    if let Some(directory) = path.parent().filter(|directory| !directory.exists()) {
        use std::os::unix::fs::DirBuilderExt as _;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(directory).map_err(failed)?;
    }
    ConfigFile::new(path).replace(text).map_err(failed)
}

impl Targets<'_> {
    /// The values `setting` has now, and whether they hold references to expand.
    fn read(&self, setting: &Setting) -> Result<(Vec<String>, bool), String> {
        match setting {
            Setting::SshConfig => {
                let text = read_text(&self.ssh_config)?.unwrap_or_default();
                let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
                Ok((split_block(text)?.1.into_iter().collect(), false))
            }
            Setting::Environment(name) => {
                let Some(environment) = self.environment else { return Ok((Vec::new(), false)) };
                let value = environment.get(name).map_err(|error| {
                    format!("({name}): expected the user's environment | received: {error}")
                })?;
                let expands = value.as_ref().is_some_and(|value| value.expands);
                Ok((value.into_iter().map(|value| value.text).collect(), expands))
            }
            Setting::Git(key) => {
                // Without git there is no telling what it says: "nothing" would make an undo
                // forget the earlier value.
                Ok((self.git_for(key)?.values(key)?, false))
            }
        }
    }

    fn git_for(&self, key: &str) -> Result<&dyn GitConfig, String> {
        self.git.ok_or_else(|| {
            format!("(git {key}): expected git in PATH to change its settings | received: no git")
        })
    }

    /// Makes `values` what `setting` says; none removes it.
    fn write(&self, setting: &Setting, values: &[String], expands: bool) -> Result<(), String> {
        match setting {
            Setting::SshConfig => {
                let text = read_text(&self.ssh_config)?.unwrap_or_default();
                write_text(
                    &self.ssh_config,
                    &with_block(&text, values.first().map(String::as_str))?,
                )
            }
            Setting::Environment(name) => {
                let Some(environment) = self.environment else { return Ok(()) };
                match values.first() {
                    Some(text) => {
                        environment.set(name, &EnvironmentValue { text: text.clone(), expands })
                    }
                    None => environment.remove(name),
                }
                .map_err(|error| {
                    format!("({name}): expected the user's environment written | received: {error}")
                })?;
                environment.announce();
                Ok(())
            }
            Setting::Git(key) => self.git_for(key)?.replace(key, values),
        }
    }

    fn records(&self) -> Result<Vec<Record>, String> {
        let Some(text) = read_text(&self.state_file)? else { return Ok(Vec::new()) };
        serde_json::from_str(&text).map_err(|error| {
            format!(
                "({}): expected the values ssh setup replaced | received: {error}",
                self.state_file.display()
            )
        })
    }

    fn keep(&self, records: &[Record]) -> Result<(), String> {
        let text = serde_json::to_string_pretty(records)
            .map_err(|error| format!("(ssh setup records): expected JSON | received: {error}"))?;
        write_text(&self.state_file, &text)
    }
}

/// One setting a run changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// Which.
    pub setting: Setting,
    /// What it says now; empty when it is not set.
    pub current: Vec<String>,
    /// What it will say; empty when it goes.
    pub new: Vec<String>,
    new_expands: bool,
}

/// What a run would do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The settings to write.
    pub changes: Vec<Change>,
    /// The settings the user changed since they were written, which stay.
    pub left: Vec<Setting>,
    /// Without git: what to put back once there is one, in the order it was written.
    waiting_for_git: Vec<Record>,
    overridden: Vec<Overridden>,
    records: Vec<Record>,
}

/// What `--apply` would change to make the settings say `wanted`.
///
/// # Errors
///
/// The message for a setting that cannot be read.
pub fn plan_apply(wanted: &Wanted, targets: &Targets<'_>) -> Result<Plan, String> {
    let config = read_text(&targets.ssh_config)?.unwrap_or_default();
    let overridden = identity_agents_elsewhere(&config)?;
    let mut plan = Plan { records: targets.records()?, overridden, ..Plan::default() };
    for (setting, value) in settings(wanted, targets) {
        let (current, expands) = targets.read(&setting)?;
        let earlier = plan.records.iter().position(|record| record.setting == setting);
        if current == [value.as_str()] {
            // A run that failed may have left a record of a value it never wrote.
            if let Some(record) = earlier.and_then(|index| plan.records.get_mut(index))
                && record.wrote(&current)
            {
                record.will_write(value);
            }
            continue;
        }
        let earlier = earlier.map(|index| plan.records.remove(index));
        // What a previous run replaced is what to put back, unless the user wrote
        // something else since. The block is ours: undoing removes it.
        let record = match earlier {
            Some(mut record) if record.wrote(&current) => {
                record.will_write(value.clone());
                record
            }
            _ => {
                let ours = setting == Setting::SshConfig;
                Record {
                    setting: setting.clone(),
                    previous: if ours { Vec::new() } else { current.clone() },
                    previous_expands: expands && !ours,
                    written: value.clone(),
                    earlier: Vec::new(),
                }
            }
        };
        plan.records.push(record);
        plan.changes.push(Change { setting, current, new: vec![value], new_expands: false });
    }
    Ok(plan)
}

/// What `--undo` would change.
///
/// # Errors
///
/// The message for a setting that cannot be read.
pub fn plan_undo(targets: &Targets<'_>) -> Result<Plan, String> {
    let mut plan = Plan::default();
    for record in targets.records()?.into_iter().rev() {
        if matches!(record.setting, Setting::Git(_)) && targets.git.is_none() {
            plan.waiting_for_git.insert(0, record);
            continue;
        }
        let (current, _) = targets.read(&record.setting)?;
        if current == record.previous {
            continue;
        }
        if !record.wrote(&current) {
            plan.left.push(record.setting);
            continue;
        }
        plan.changes.push(Change {
            setting: record.setting,
            current,
            new: record.previous,
            new_expands: record.previous_expands,
        });
    }
    Ok(plan)
}

fn write_changes(plan: &Plan, targets: &Targets<'_>) -> Result<(), String> {
    plan.changes
        .iter()
        .try_for_each(|change| targets.write(&change.setting, &change.new, change.new_expands))
}

/// Carries out a plan of [`plan_apply`]. The earlier values are saved first, so that a run
/// that fails half way can still be undone.
///
/// # Errors
///
/// The message for the first setting that cannot be written.
pub fn apply(plan: &Plan, targets: &Targets<'_>) -> Result<(), String> {
    targets.keep(&plan.records)?;
    write_changes(plan, targets)?;
    targets.keep(&finished(&plan.records))
}

/// Carries out a plan of [`plan_undo`] and forgets the records, except those that wait for
/// git.
///
/// # Errors
///
/// The message for the first setting that cannot be written; the records stay then.
pub fn undo(plan: &Plan, targets: &Targets<'_>) -> Result<(), String> {
    write_changes(plan, targets)?;
    if !plan.waiting_for_git.is_empty() {
        return targets.keep(&plan.waiting_for_git);
    }
    match std::fs::remove_file(&targets.state_file) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "({}): expected it removed | received: {error}",
            targets.state_file.display()
        )),
    }
}

/// The plan as the user reads it before being asked: each setting, what it will say and
/// what it says now.
#[must_use]
pub fn describe(plan: &Plan) -> String {
    // A signing key's comment is the name of its item, which somebody else may have chosen.
    let indented = |values: &[String]| {
        values
            .iter()
            .flat_map(|value| value.lines())
            .map(|line| format!("\n      {}", without_disguises(line)))
            .collect()
    };
    let mut out = String::new();
    for change in &plan.changes {
        let name = change.setting.label();
        let new: String = indented(&change.new);
        let current: String = indented(&change.current);
        let line = match (change.current.is_empty(), change.new.is_empty()) {
            (true, false) => tr!("  {name}: set to{new}", name = name, new = new),
            (false, false) => tr!(
                "  {name}: set to{new}\n    replacing{current}",
                name = name,
                new = new,
                current = current
            ),
            (_, true) => {
                tr!("  {name}: remove{current}", name = name, current = current)
            }
        };
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&describe_overridden(&plan.overridden));
    for setting in &plan.left {
        out.push_str(&tr!(
            "  {name}: changed since it was set up, so it stays as it is",
            name = setting.label()
        ));
        out.push('\n');
    }
    out.push_str(&describe_waiting_for_git(plan));
    out
}

/// What an undo without git leaves, and how to finish it; empty when it leaves nothing.
fn describe_waiting_for_git(plan: &Plan) -> String {
    if plan.waiting_for_git.is_empty() {
        return String::new();
    }
    let names: Vec<String> =
        plan.waiting_for_git.iter().map(|record| record.setting.label()).collect();
    tr!(
        "Left as set up, because changing it needs git in PATH and none was found: {names}. \
         Once git is there, run `chaveiro ssh setup --undo` again to put the old values back.\n",
        names = names.join(", ")
    )
}

/// Why no signing key was picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoSigningKey {
    /// The agent does not run, so it serves none.
    AgentNotRunning,
    /// The agent serves no key.
    NoneServed,
    /// It serves several and `--signing-key` named none of them.
    Several(Vec<String>),
}

/// The key git should sign with: the one `requested` names, or the only one served.
///
/// # Errors
///
/// A `requested` name that no served key has.
pub fn signing_key<'a>(
    served: Option<&'a [SshKey]>,
    requested: Option<&str>,
) -> Result<Result<&'a SshKey, NoSigningKey>, String> {
    let keys = served.unwrap_or_default();
    // Only for the terminal: whoever shares an item names it.
    let names = || keys.iter().map(|key| without_disguises(&key.name)).collect::<Vec<_>>();
    if let Some(name) = requested {
        return keys.iter().find(|key| key.name == name).map(Ok).ok_or_else(|| {
            tr!(
                "(--signing-key): expected a key the agent serves ({served}) | received: {name}",
                served = names().join(", "),
                name = format!("{name:?}")
            )
        });
    }
    Ok(match keys {
        [only] => Ok(only),
        [] if served.is_none() => Err(NoSigningKey::AgentNotRunning),
        [] => Err(NoSigningKey::NoneServed),
        _ => Err(NoSigningKey::Several(names())),
    })
}

/// What `--apply` says when it leaves commit signing alone.
#[must_use]
pub fn signing_left_alone(why: &NoSigningKey) -> String {
    match why {
        NoSigningKey::AgentNotRunning => {
            tr!("Commit signing is left as it is: the agent does not run. Start it and run \
             `chaveiro ssh setup --apply` again.")
            .to_owned()
        }
        NoSigningKey::NoneServed => {
            tr!("Commit signing is left as it is: the agent serves no key. Add one with \
             `chaveiro ssh add <file>` and run `chaveiro ssh setup --apply` again.")
            .to_owned()
        }
        NoSigningKey::Several(names) => tr!(
            "Commit signing is left as it is: the agent serves several keys ({names}). Pick one \
             with `--signing-key <name>`.",
            names = names.join(", ")
        ),
    }
}

/// What `--apply` works with.
pub struct Apply<'a> {
    /// Where the settings are.
    pub targets: Targets<'a>,
    /// The settings to write; the signing key is picked here.
    pub wanted: Wanted,
    /// The keys the agent serves; `None` when it does not run.
    pub served: Option<Vec<SshKey>>,
    /// `--signing-key`.
    pub signing_key: Option<String>,
    /// The line for the shell profile, where the environment is not written.
    pub shell_line: Option<String>,
    /// What the output ends with whatever the answer: see `render::ssh_setup_notes`.
    pub notes: String,
}

/// Asks the user about the changes a preview lists.
pub type Confirm<'a> = &'a mut dyn FnMut(&str) -> Result<bool, String>;

/// `chaveiro ssh setup --apply`: shows the changes, asks once through `confirm`, writes them
/// and returns what to print.
///
/// # Errors
///
/// A `--signing-key` no served key has, before anything is asked or written; or a setting
/// that cannot be read or written.
pub fn run_apply(mut run: Apply<'_>, confirm: Confirm<'_>) -> Result<String, String> {
    let picked = signing_key(run.served.as_deref(), run.signing_key.as_deref())?;
    let mut notes = Vec::new();
    match picked {
        Ok(key) if run.targets.git.is_some() => {
            run.wanted.signing_key = Some(key.public_key.clone());
        }
        Ok(_) => {}
        Err(why) if run.targets.git.is_some() => notes.push(signing_left_alone(&why)),
        Err(_) => {}
    }
    if run.targets.git.is_none() {
        notes.push(tr!("git was not found, so its settings are left as they are.").to_owned());
    }
    let plan = plan_apply(&run.wanted, &run.targets)?;
    let mut out = if plan.changes.is_empty() {
        // Nothing to ask, and still to be told.
        describe_overridden(&plan.overridden) + tr!("Everything is already set up.\n")
    } else if confirm(&describe(&plan))? {
        apply(&plan, &run.targets)?;
        let mut done =
            tr!("Done. `chaveiro ssh setup --undo` puts the old values back.\n").to_owned();
        if run.targets.environment.is_some() {
            done.push_str(tr!("Open a new terminal to get the new SSH_AUTH_SOCK.\n"));
        }
        done
    } else {
        return Ok(tr!("Nothing was changed.\n").to_owned() + &run.notes);
    };
    if let Some(line) = &run.shell_line {
        notes.push(tr!(
            "For ssh-add and other programs that read only the environment, add this line to \
             your shell profile:\n\n    {line}",
            line = line
        ));
    }
    for note in notes {
        out.push('\n');
        out.push_str(&note);
        out.push('\n');
    }
    out.push_str(&run.notes);
    Ok(out)
}

/// `chaveiro ssh setup --undo`: shows what goes back, asks once through `confirm` and puts
/// it back.
///
/// # Errors
///
/// A setting that cannot be read or written.
pub fn run_undo(targets: &Targets<'_>, confirm: Confirm<'_>) -> Result<String, String> {
    let plan = plan_undo(targets)?;
    if plan.changes.is_empty() {
        let mut out = describe(&plan);
        if plan.waiting_for_git.is_empty() {
            out.push_str(tr!("There is nothing to undo.\n"));
        }
        undo(&plan, targets)?;
        return Ok(out);
    }
    if !confirm(&describe(&plan))? {
        return Ok(tr!("Nothing was changed.\n").to_owned());
    }
    undo(&plan, targets)?;
    if !plan.waiting_for_git.is_empty() {
        return Ok(
            tr!("The other old values are back.\n").to_owned() + &describe_waiting_for_git(&plan)
        );
    }
    Ok(tr!("The old values are back.\n").to_owned())
}

#[cfg(test)]
mod tests;
